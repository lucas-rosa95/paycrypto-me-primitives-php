<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;
use PayCryptoMe\Primitives\Internal\Core\FieldProjectable;

/**
 * @internal
 */
final readonly class ExtendedPublicKeyRequest implements FieldProjectable
{
    public string $networkId;
    public string $policy;
    public string $extendedPublicKey;
    /** @var non-empty-list<int> */
    public array $relativePath;

    public function __construct(
        #[\SensitiveParameter]
        mixed $networkId,
        #[\SensitiveParameter]
        mixed $policy,
        #[\SensitiveParameter]
        mixed $extendedPublicKey,
        #[\SensitiveParameter]
        mixed $relativePath,
    ) {
        if (
            !is_string($networkId) || $networkId === ''
            || !is_string($policy) || $policy === ''
            || !is_string($extendedPublicKey) || $extendedPublicKey === ''
        ) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-admitted-request');
        }
        if (!is_array($relativePath)) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-relative-path-type');
        }
        if ($relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
            throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
        }
        $ownedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
            }
            $ownedPath[] = $coord;
        }
        $this->networkId = $networkId;
        $this->policy = $policy;
        $this->extendedPublicKey = $extendedPublicKey;
        $this->relativePath = $ownedPath;
    }

    public function projectField(string $field): mixed
    {
        return match ($field) {
            'relativePath' => $this->relativePath,
            default => throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-request-field'),
        };
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('ExtendedPublicKeyRequest cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('ExtendedPublicKeyRequest cannot be unserialized.');
    }
}
