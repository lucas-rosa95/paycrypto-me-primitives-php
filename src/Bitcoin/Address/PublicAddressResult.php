<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class PublicAddressResult implements \Serializable
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';

    /** @var list<int> */
    public array $relativePath;

    /**
     * @param array<mixed> $relativePath Non-empty list of 1..255 non-hardened child indices (0..2147483647), deep-detached.
     * @throws PrimitivesException INTERNAL_FAILURE if invariants fail (empty address, unknown policy, invalid networkId, invalid relativePath).
     */
    public function __construct(
        public string $address,
        public string $networkId,
        public string $policy,
        #[\SensitiveParameter]
        array $relativePath,
    ) {
        if (
            $address === ''
            || strlen($address) > 160
            || preg_match('/\A[\x21-\x7e]+\z/', $address) !== 1
            || $networkId === ''
            || strlen($networkId) > 64
            || preg_match(self::IDENTIFIER_PATTERN, $networkId) !== 1
            || !in_array($policy, AddressPolicy::ALL, true)
            || $relativePath === []
            || count($relativePath) > 255
            || !array_is_list($relativePath)
        ) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $cleanPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanPath[] = $coord;
        }
        $this->relativePath = $cleanPath;
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('PublicAddressResult cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('PublicAddressResult cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('PublicAddressResult cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('PublicAddressResult cannot be unserialized.');
    }
}
