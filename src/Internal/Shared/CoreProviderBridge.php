<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;
use PayCryptoMe\Primitives\Internal\Core\GenericProviderWiring;
use PayCryptoMe\Primitives\Provider\Base58Check;
use PayCryptoMe\Primitives\Provider\HmacSha512;
use PayCryptoMe\Primitives\Provider\Ripemd160;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;
use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;
use PayCryptoMe\Primitives\Provider\Sha256;

/**
 * @internal
 */
final class CoreProviderBridge
{
    /** @var array<string, class-string> */
    public const array M06_CONTRACTS = [
        'sha256' => Sha256::class,
        'ripemd160' => Ripemd160::class,
        'hmac-sha512' => HmacSha512::class,
        'secp256k1-point-ops' => Secp256k1PointOperations::class,
        'base58check' => Base58Check::class,
    ];

    /** @var array<string, class-string> */
    public const array M07_CONTRACTS = [
        'sha256' => Sha256::class,
        'ripemd160' => Ripemd160::class,
        'hmac-sha512' => HmacSha512::class,
        'secp256k1-point-ops' => Secp256k1PointOperations::class,
        'base58check' => Base58Check::class,
        'segwit-v0-keyhash-encoder' => SegwitV0KeyHashEncoder::class,
    ];

    private function __construct() {}

    public static function buildWiring(
        Sha256 $sha256,
        Ripemd160 $ripemd160,
        HmacSha512 $hmacSha512,
        Secp256k1PointOperations $secp256k1,
        Base58Check $base58Check,
        ?SegwitV0KeyHashEncoder $segwitV0KeyHashEncoder,
    ): GenericProviderWiring {
        $map = [
            'sha256' => new BridgedSha256($sha256),
            'ripemd160' => new BridgedRipemd160($ripemd160),
            'hmac-sha512' => new BridgedHmacSha512($hmacSha512),
            'secp256k1-point-ops' => new BridgedSecp256k1($secp256k1),
            'base58check' => new BridgedBase58Check($base58Check),
        ];
        $contracts = self::M06_CONTRACTS;
        if ($segwitV0KeyHashEncoder !== null) {
            $map['segwit-v0-keyhash-encoder'] = new BridgedSegwitV0Encoder($segwitV0KeyHashEncoder);
            $contracts = self::M07_CONTRACTS;
        }

        return GenericProviderWiring::fromMap($map, $contracts);
    }

    /**
     * Translates PrimitivesException -> CoreException inside ProviderBoundary::call closures (G11)
     * so INPUT_ADMITTING preserves MALFORMED_INPUT while INTERNAL_STAGE remaps unexpected
     * MALFORMED_INPUT to PROVIDER_FAILURE.
     *
     * @template T
     * @param callable(): T $call
     * @return T
     */
    public static function invoke(
        #[\SensitiveParameter]
        callable $call,
    ): mixed {
        try {
            return $call();
        } catch (PrimitivesException $e) {
            throw new CoreException(self::mapReasonToCore($e->reason));
        }
    }

    private static function mapReasonToCore(FailureReason $reason): CoreFailureReason
    {
        return match ($reason) {
            FailureReason::MALFORMED_INPUT => CoreFailureReason::MALFORMED_INPUT,
            FailureReason::UNSUPPORTED_INTENT => CoreFailureReason::UNSUPPORTED_INTENT,
            FailureReason::UNSUPPORTED_VERSION => CoreFailureReason::UNSUPPORTED_VERSION,
            FailureReason::INCOMPATIBLE_INTENT => CoreFailureReason::INCOMPATIBLE_INTENT,
            FailureReason::PATH_BOUNDS => CoreFailureReason::BOUNDS_EXCEEDED,
            FailureReason::INVALID_CHILD => CoreFailureReason::DERIVATION_REJECTED,
            FailureReason::INVALID_DEFINITION => CoreFailureReason::INVALID_DEFINITION,
            FailureReason::ENVIRONMENT_FAILURE => CoreFailureReason::ENVIRONMENT_FAILURE,
            FailureReason::PROVIDER_FAILURE => CoreFailureReason::PROVIDER_FAILURE,
            FailureReason::INTERNAL_FAILURE => CoreFailureReason::INTERNAL_FAILURE,
        };
    }
}
