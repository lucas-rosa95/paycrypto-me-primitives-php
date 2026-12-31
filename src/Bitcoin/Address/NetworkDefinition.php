<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;

final readonly class NetworkDefinition implements \Serializable
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';

    /** @var list<array{0: string, 1: string}> Sorted lexicographically by versionHex (strcmp lowercase) */
    private array $publicVersionsHex;
    /** @var array<string, string> policy => 4-byte raw version */
    private array $policyToVersionBytes;
    /** @var array<string, string> "\x00"-prefixed 4-byte raw version => policy */
    private array $versionBytesToPolicy;

    /**
     * @param list<array{0: string, 1: string}> $publicVersionsHex
     * @param array<string, string> $policyToVersionBytes
     * @param array<string, string> $versionBytesToPolicy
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
     * Data-only pair-list admission (C5 F3). Validates identifier, 1B hex versions, lowercase HRP,
     * and the complete 3-policy O02 public version map (4B hex).
     * DerivePublicAddress only admits networks semantically equivalent to NetworkDefinitions::shipped().
     *
     * @throws PrimitivesException INVALID_DEFINITION on malformed/missing/duplicate/invalid entries.
     */
    public static function fromEntries(mixed $entries): self
    {
        if (!is_array($entries) || $entries === [] || !array_is_list($entries)) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(code: 'entries-not-list', field: 'entries'),
            );
        }

        $allowedKeys = [
            'identifier' => true,
            'p2pkhVersion' => true,
            'p2shVersion' => true,
            'segwitHrp' => true,
            'publicVersions' => true,
        ];
        /** @var array<string, int> $seenOrdinals */
        $seenOrdinals = [];
        /** @var array<string, mixed> $fields */
        $fields = [];

        foreach ($entries as $idx => $pair) {
            $ordinal = $idx + 1;
            if (!is_array($pair) || !array_is_list($pair) || count($pair) !== 2 || !is_string($pair[0])) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'malformed-entry-pair', field: 'entries', entryIndex: $ordinal),
                );
            }
            $key = $pair[0];
            if (!isset($allowedKeys[$key])) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'unknown-network-field', field: 'entries', entryIndex: $ordinal),
                );
            }
            if (isset($seenOrdinals[$key])) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(
                        code: 'duplicate-network-field',
                        field: 'entries',
                        entryIndex: $seenOrdinals[$key],
                        duplicateEntryIndex: $ordinal,
                    ),
                );
            }
            $seenOrdinals[$key] = $ordinal;
            $fields[$key] = $pair[1];
        }

        if (count($seenOrdinals) !== count($allowedKeys)) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(code: 'missing-network-field', field: 'entries'),
            );
        }

        $rawId = $fields['identifier'] ?? null;
        if (!is_string($rawId) || $rawId === '' || strlen($rawId) > 64 || preg_match(self::IDENTIFIER_PATTERN, $rawId) !== 1) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(
                    code: 'invalid-network-identifier',
                    field: 'entries',
                    entryIndex: $seenOrdinals['identifier'] ?? null,
                ),
            );
        }
        $identifier = $rawId;

        $rawP2pkh = $fields['p2pkhVersion'] ?? null;
        if (!is_string($rawP2pkh) || preg_match('/\A[0-9a-f]{2}\z/', $rawP2pkh) !== 1) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(
                    code: 'invalid-p2pkh-version',
                    field: 'entries',
                    entryIndex: $seenOrdinals['p2pkhVersion'] ?? null,
                ),
            );
        }
        $p2pkhHex = $rawP2pkh;

        $rawP2sh = $fields['p2shVersion'] ?? null;
        if (!is_string($rawP2sh) || preg_match('/\A[0-9a-f]{2}\z/', $rawP2sh) !== 1) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(
                    code: 'invalid-p2sh-version',
                    field: 'entries',
                    entryIndex: $seenOrdinals['p2shVersion'] ?? null,
                ),
            );
        }
        $p2shHex = $rawP2sh;

        $rawHrp = $fields['segwitHrp'] ?? null;
        if (!is_string($rawHrp) || preg_match('/\A[a-z0-9]{1,83}\z/', $rawHrp) !== 1) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(
                    code: 'invalid-segwit-hrp',
                    field: 'entries',
                    entryIndex: $seenOrdinals['segwitHrp'] ?? null,
                ),
            );
        }
        $segwitHrp = $rawHrp;

        $rawVersions = $fields['publicVersions'] ?? null;
        $pvOrdinal = $seenOrdinals['publicVersions'] ?? null;
        if (
            !is_array($rawVersions)
            || !array_is_list($rawVersions)
            || count($rawVersions) !== count(AddressPolicy::ALL)
        ) {
            throw new PrimitivesException(
                FailureReason::INVALID_DEFINITION,
                SetupDiagnostic::create(code: 'invalid-public-versions', field: 'entries', entryIndex: $pvOrdinal),
            );
        }

        /** @var list<array{0: string, 1: string}> $versionPairs */
        $versionPairs = [];
        /** @var array<string, string> $policyToBytes */
        $policyToBytes = [];
        /** @var array<string, string> $bytesToPolicy */
        $bytesToPolicy = [];

        foreach ($rawVersions as $row) {
            if (!is_array($row) || !array_is_list($row) || count($row) !== 2 || !is_string($row[0]) || !is_string($row[1])) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'malformed-public-version-pair', field: 'entries', entryIndex: $pvOrdinal),
                );
            }
            $verHex = $row[0];
            $policy = $row[1];
            if (preg_match('/\A[0-9a-f]{8}\z/', $verHex) !== 1 || !in_array($policy, AddressPolicy::ALL, true)) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'invalid-public-version-entry', field: 'entries', entryIndex: $pvOrdinal),
                );
            }
            $verBytes = hex2bin($verHex);
            if (!is_string($verBytes) || strlen($verBytes) !== 4) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'invalid-public-version-entry', field: 'entries', entryIndex: $pvOrdinal),
                );
            }
            // Prefixing with "\x00" prevents PHP numeric-string array-key coercion even for ASCII-digit 4-byte binaries like '31323334' ("1234").
            $verKey = "\x00" . $verBytes;
            if (isset($policyToBytes[$policy]) || isset($bytesToPolicy[$verKey])) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'duplicate-public-version-mapping', field: 'entries', entryIndex: $pvOrdinal),
                );
            }
            $policyToBytes[$policy] = $verBytes;
            $bytesToPolicy[$verKey] = $policy;
            $versionPairs[] = [$verHex, $policy];
        }

        usort(
            $versionPairs,
            static fn(array $a, array $b): int => strcmp($a[0], $b[0]),
        );

        return new self(
            $identifier,
            $p2pkhHex,
            $p2shHex,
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
     * Returns 4 raw bytes for a mapped policy string, or null for a well-typed unmapped policy string.
     *
     * @throws PrimitivesException MALFORMED_INPUT when $policy is not a string or is empty.
     */
    public function publicVersionBytesForPolicy(mixed $policy): ?string
    {
        if (!is_string($policy) || $policy === '') {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return $this->policyToVersionBytes[$policy] ?? null;
    }

    /**
     * Returns policy string for a mapped 4-byte raw version, or null for a well-typed 4-byte unmapped version.
     *
     * @throws PrimitivesException MALFORMED_INPUT when $versionBytes is not a 4-byte string.
     */
    public function policyForPublicVersionBytes(mixed $versionBytes): ?string
    {
        if (!is_string($versionBytes) || strlen($versionBytes) !== 4) {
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

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('NetworkDefinition cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('NetworkDefinition cannot be unserialized.');
    }
}
