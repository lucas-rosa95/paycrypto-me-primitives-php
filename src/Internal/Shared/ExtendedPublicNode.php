<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;
use PayCryptoMe\Primitives\Internal\Core\FieldProjectable;

/**
 * @internal
 */
final readonly class ExtendedPublicNode implements FieldProjectable
{
    public string $version;
    public int $depth;
    public string $parentFingerprint;
    public int $childNumber;
    public string $chainCode;
    public string $publicKey;

    public function __construct(
        #[\SensitiveParameter]
        string $version,
        #[\SensitiveParameter]
        int $depth,
        #[\SensitiveParameter]
        string $parentFingerprint,
        #[\SensitiveParameter]
        int $childNumber,
        #[\SensitiveParameter]
        string $chainCode,
        #[\SensitiveParameter]
        string $publicKey,
    ) {
        if (
            strlen($version) !== 4
            || $depth < 0 || $depth > 255
            || strlen($parentFingerprint) !== 4
            || $childNumber < 0 || $childNumber > 4294967295
            || strlen($chainCode) !== 32
            || strlen($publicKey) !== 33
            || ($publicKey[0] !== "\x02" && $publicKey[0] !== "\x03")
        ) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-extended-public-node');
        }
        $this->version = $version;
        $this->depth = $depth;
        $this->parentFingerprint = $parentFingerprint;
        $this->childNumber = $childNumber;
        $this->chainCode = $chainCode;
        $this->publicKey = $publicKey;
    }

    public function projectField(string $field): mixed
    {
        return match ($field) {
            'publicKey' => $this->publicKey,
            default => throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-node-field'),
        };
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('ExtendedPublicNode cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('ExtendedPublicNode cannot be unserialized.');
    }
}
