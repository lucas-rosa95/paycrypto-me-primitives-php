<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class PointAdditionOutcome
{
    private const string ZERO_32 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    private const string FIELD_PRIME_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xfc\x2f";

    private function __construct(
        private bool $infinity,
        #[\SensitiveParameter]
        private ?string $compressedPublicKey,
    ) {}

    /**
     * Constructs a finite secp256k1 point addition outcome from a 33-byte raw binary SEC1 compressed public key.
     *
     * Validates structural prefix (`0x02` or `0x03`) and x-coordinate field range (`0 < x < p`) without
     * re-verifying the secp256k1 curve equation.
     *
     * @param string $compressedPublicKey 33-byte raw binary SEC1 compressed public key (`0x02`/`0x03` prefix, `0 < x < p`).
     * @throws PrimitivesException PROVIDER_FAILURE when the key is not a valid 33-byte compressed SEC1 encoding with `0 < x < p`.
     */
    public static function finite(
        #[\SensitiveParameter]
        string $compressedPublicKey,
    ): self {
        if (
            strlen($compressedPublicKey) !== 33
            || ($compressedPublicKey[0] !== "\x02" && $compressedPublicKey[0] !== "\x03")
        ) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        $xBytes = substr($compressedPublicKey, 1, 32);
        if (strcmp($xBytes, self::ZERO_32) <= 0 || strcmp($xBytes, self::FIELD_PRIME_BIN) >= 0) {
            throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
        }

        return new self(false, $compressedPublicKey);
    }

    public static function infinity(): self
    {
        return new self(true, null);
    }

    public function isInfinity(): bool
    {
        return $this->infinity;
    }

    /**
     * Returns the 33-byte raw binary SEC1 compressed public key of a finite outcome.
     *
     * @return string 33-byte raw binary SEC1 compressed public key.
     * @throws PrimitivesException INTERNAL_FAILURE when invoked on an `infinity()` outcome.
     */
    public function compressedPublicKey(): string
    {
        if ($this->infinity || $this->compressedPublicKey === null) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return $this->compressedPublicKey;
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('PointAdditionOutcome cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('PointAdditionOutcome cannot be unserialized.');
    }
}
