<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;

final readonly class NetworkDefinition
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';

    /** @var list<array{0: string, 1: string}> Sorted lexicographically by versionHex (strcmp lowercase) */
    private array $publicVersionsHex;
    /** @var array<string, string> policy value => 4-byte raw version */
    private array $policyToVersionBytes;
    /** @var array<string, AddressPolicy> "\x00"-prefixed 4-byte raw version => policy */
    private array $versionBytesToPolicy;

    /**
     * @param list<array{0: string, 1: string}> $publicVersionsHex
     * @param array<string, string> $policyToVersionBytes
     * @param array<string, AddressPolicy> $versionBytesToPolicy
     */
    private function __construct(
        public string $identifier,
        public string $p2pkhVersionHex,
        public string $p2shVersionHex,
        public string $segwitHrp,
        array $publicVersionsHex,
        array $policyToVersionBytes,
        array $versionBytesToPolicy,
    ) {
        $this->publicVersionsHex = $publicVersionsHex;
        $this->policyToVersionBytes = $policyToVersionBytes;
        $this->versionBytesToPolicy = $versionBytesToPolicy;
    }

    /**
     * Constructs an immutable, validated Bitcoin network address definition.
     * DerivePublicAddress only admits networks semantically equivalent to NetworkDefinitions::shipped().
     *
     * @throws PrimitivesException INVALID_DEFINITION when any identifier, hex version byte, HRP, or BIP32 version mapping is invalid or duplicated.
     */
    public static function define(
        string $identifier,
        string $p2pkhVersionHex,
        string $p2shVersionHex,
        string $segwitHrp,
        string $p2pkhPublicVersionHex,
        string $p2shP2wpkhPublicVersionHex,
        string $p2wpkhPublicVersionHex,
    ): self {
        if ($identifier === '' || strlen($identifier) > 64 || preg_match(self::IDENTIFIER_PATTERN, $identifier) !== 1) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(code: 'invalid-network-identifier', field: 'identifier'),
            );
        }

        if (preg_match('/\A[0-9a-f]{2}\z/', $p2pkhVersionHex) !== 1) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(code: 'invalid-p2pkh-version', field: 'p2pkhVersionHex'),
            );
        }

        if (preg_match('/\A[0-9a-f]{2}\z/', $p2shVersionHex) !== 1) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(code: 'invalid-p2sh-version', field: 'p2shVersionHex'),
            );
        }

        if (preg_match('/\A[a-z0-9]{1,83}\z/', $segwitHrp) !== 1) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(code: 'invalid-segwit-hrp', field: 'segwitHrp'),
            );
        }

        $policyVersions = [
            ['field' => 'p2pkhPublicVersionHex', 'policy' => AddressPolicy::P2PKH, 'hex' => $p2pkhPublicVersionHex],
            ['field' => 'p2shP2wpkhPublicVersionHex', 'policy' => AddressPolicy::P2SH_P2WPKH, 'hex' => $p2shP2wpkhPublicVersionHex],
            ['field' => 'p2wpkhPublicVersionHex', 'policy' => AddressPolicy::P2WPKH, 'hex' => $p2wpkhPublicVersionHex],
        ];

        /** @var list<array{0: string, 1: string}> $versionPairs */
        $versionPairs = [];
        /** @var array<string, string> $policyToBytes */
        $policyToBytes = [];
        /** @var array<string, AddressPolicy> $bytesToPolicy */
        $bytesToPolicy = [];

        foreach ($policyVersions as $entry) {
            $field = $entry['field'];
            $policy = $entry['policy'];
            $verHex = $entry['hex'];

            if (preg_match('/\A[0-9a-f]{8}\z/', $verHex) !== 1) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'invalid-public-version-entry', field: $field),
                );
            }
            $verBytes = hex2bin($verHex);
            if (!is_string($verBytes) || strlen($verBytes) !== 4) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'invalid-public-version-entry', field: $field),
                );
            }
            // Prefixing with "\x00" prevents PHP numeric-string array-key coercion even for ASCII-digit 4-byte binaries like '31323334' ("1234").
            $verKey = "\x00" . $verBytes;
            if (isset($bytesToPolicy[$verKey])) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'duplicate-public-version-mapping', field: $field),
                );
            }
            $policyToBytes[$policy->value] = $verBytes;
            $bytesToPolicy[$verKey] = $policy;
            $versionPairs[] = [$verHex, $policy->value];
        }

        usort(
            $versionPairs,
            static fn(array $a, array $b): int => strcmp($a[0], $b[0]),
        );

        return new self(
            $identifier,
            $p2pkhVersionHex,
            $p2shVersionHex,
            $segwitHrp,
            $versionPairs,
            $policyToBytes,
            $bytesToPolicy,
        );
    }

    public function p2pkhVersionBytes(): string
    {
        $bin = hex2bin($this->p2pkhVersionHex);
        if (!is_string($bin) || strlen($bin) !== 1) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return $bin;
    }

    public function p2shVersionBytes(): string
    {
        $bin = hex2bin($this->p2shVersionHex);
        if (!is_string($bin) || strlen($bin) !== 1) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return $bin;
    }

    /**
     * Returns the 4 raw BIP32 public version bytes mapped to the given policy.
     */
    public function publicVersionBytesForPolicy(AddressPolicy $policy): string
    {
        return $this->policyToVersionBytes[$policy->value]
            ?? throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
    }

    /**
     * Returns the policy mapped to a 4-byte raw BIP32 public version, or null if unmapped.
     *
     * @throws PrimitivesException MALFORMED_INPUT when $versionBytes is not an exact 4-byte string.
     */
    public function policyForPublicVersionBytes(string $versionBytes): ?AddressPolicy
    {
        if (strlen($versionBytes) !== 4) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return $this->versionBytesToPolicy["\x00" . $versionBytes] ?? null;
    }

    /**
     * Detached copy sorted by versionHex (strcmp lowercase): list<array{0: string, 1: string}> ([versionHex, policy]).
     * Always contains the full 3-policy O02 map; active operation routes live in inspect()->supportedRoutes.
     *
     * @return list<array{0: string, 1: string}>
     */
    public function publicVersionsHex(): array
    {
        $detached = [];
        foreach ($this->publicVersionsHex as $pair) {
            $detached[] = [$pair[0], $pair[1]];
        }

        return $detached;
    }

    public function semanticallyEquals(self $other): bool
    {
        return $this->identifier === $other->identifier
            && $this->p2pkhVersionHex === $other->p2pkhVersionHex
            && $this->p2shVersionHex === $other->p2shVersionHex
            && $this->segwitHrp === $other->segwitHrp
            && $this->publicVersionsHex === $other->publicVersionsHex;
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('NetworkDefinition cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('NetworkDefinition cannot be unserialized.');
    }
}
