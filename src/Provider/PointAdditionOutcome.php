<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class PointAdditionOutcome implements \Serializable
{
    private const string ZERO_32 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    private const string FIELD_PRIME_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xfc\x2f";

    private function __construct(
        private bool $infinity,
        #[\SensitiveParameter]
        private ?string $compressedPublicKey,
    ) {}

    public static function finite(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
    ): self {
        if (
            !is_string($compressedPublicKey)
            || strlen($compressedPublicKey) !== 33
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

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('PointAdditionOutcome cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('PointAdditionOutcome cannot be unserialized.');
    }
}
