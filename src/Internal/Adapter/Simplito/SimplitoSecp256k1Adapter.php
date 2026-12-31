<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Adapter\Simplito;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;

/**
 * Exact Issue #50 Simplito elliptic-php 1.0.13 adapter obligations:
 * - Pre-parse 33B / 0x02|0x03 / 0 < x < FIELD_PRIME / ctype_xdigit (blocks raw mod-p x_over_field acceptance)
 * - Exact Exception('Invalid point') -> MALFORMED_INPUT
 * - Post-parse validate()['result'] !== true, non-canonical round-trip, or other Throwable -> PROVIDER_FAILURE
 * - Single-parse addScalar checking 0 <= tweak < n without mod-n reduction (tweak === 0 valid after parent check)
 *
 * @internal
 */
final class SimplitoSecp256k1Adapter implements Secp256k1PointOperations
{
    private const string FIELD_PRIME_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xfc\x2f";
    private const string GROUP_ORDER_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x41";
    private const string ZERO_32 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

    private ?\Elliptic\EC $ec = null;

    public function __construct(
        private readonly ?\Closure $validateOverride = null,
        private readonly ?\Closure $roundTripOverride = null,
    ) {}

    public static function assertAvailable(): void
    {
        if (
            !extension_loaded('gmp')
            || !class_exists(\GMP::class, false)
            || !class_exists(\Elliptic\EC::class)
            || !class_exists(\BN\BN::class)
        ) {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        }
    }

    public function admit(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
    ): string {
        return $this->parseAndValidate($compressedPublicKey)['canonical'];
    }

    public function addScalar(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
        #[\SensitiveParameter]
        mixed $tweak,
    ): PointAdditionOutcome {
        if (!is_string($tweak) || strlen($tweak) !== 32 || strcmp($tweak, self::GROUP_ORDER_BIN) >= 0) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        $admitted = $this->parseAndValidate($compressedPublicKey);
        if ($tweak === self::ZERO_32) {
            return PointAdditionOutcome::finite($admitted['canonical']);
        }

        $tweakHex = bin2hex($tweak);
        if (!ctype_xdigit($tweakHex)) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        try {
            $ec = $this->ec();
            $point = $admitted['point'];
            $g = $ec->g;
            if (!method_exists($point, 'add') || !is_object($g) || !method_exists($g, 'mul')) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            $sum = $point->add($g->mul(new \BN\BN($tweakHex, 16)));
            if (!is_object($sum) || !method_exists($sum, 'isInfinity') || !method_exists($sum, 'encode')) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            if ($sum->isInfinity() === true) {
                return PointAdditionOutcome::infinity();
            }
            $serialized = $sum->encode('hex', true);
        } catch (PrimitivesException $e) {
            throw $e;
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }
        $outBytes = hex2bin(strtolower($serialized));
        if (!is_string($outBytes) || strlen($outBytes) !== 33) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return PointAdditionOutcome::finite($outBytes);
    }

    /**
     * @return array{canonical: string, point: object}
     */
    private function parseAndValidate(
        #[\SensitiveParameter]
        mixed $point,
    ): array {
        if (!is_string($point) || strlen($point) !== 33) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        $prefix = $point[0];
        if ($prefix !== "\x02" && $prefix !== "\x03") {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }
        $xBytes = substr($point, 1);
        if (strcmp($xBytes, self::ZERO_32) <= 0 || strcmp($xBytes, self::FIELD_PRIME_BIN) >= 0) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        $hex = bin2hex($point);
        if (!ctype_xdigit($hex)) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        $ec = $this->ec();

        try {
            $key = $ec->keyFromPublic($hex, 'hex');
        } catch (PrimitivesException $e) {
            throw $e;
        } catch (\Exception $error) {
            if ($error::class === \Exception::class && $error->getMessage() === 'Invalid point') {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }

            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        if (!is_object($key) || !method_exists($key, 'validate') || !method_exists($key, 'getPublic')) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        try {
            $validation = $this->validateOverride !== null
                ? ($this->validateOverride)($key)
                : $key->validate();
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        if (
            !is_array($validation)
            || !array_key_exists('result', $validation)
            || !is_bool($validation['result'])
            || $validation['result'] !== true
        ) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        try {
            $serialized = $this->roundTripOverride !== null
                ? ($this->roundTripOverride)($key)
                : $key->getPublic(true, 'hex');
            $parsedPoint = $key->getPublic();
        } catch (\Throwable) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        if (
            !is_object($parsedPoint)
            || !is_string($serialized)
            || strlen($serialized) !== 66
            || !ctype_xdigit($serialized)
        ) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        $canonical = hex2bin(strtolower($serialized));
        if (!is_string($canonical) || $canonical !== $point) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return ['canonical' => $canonical, 'point' => $parsedPoint];
    }

    private function ec(): \Elliptic\EC
    {
        if ($this->ec === null) {
            if (
                !extension_loaded('gmp')
                || !class_exists(\GMP::class, false)
                || !class_exists(\Elliptic\EC::class)
                || !class_exists(\BN\BN::class)
            ) {
                throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
            }
            try {
                $this->ec = new \Elliptic\EC('secp256k1');
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
        }

        return $this->ec;
    }
}
