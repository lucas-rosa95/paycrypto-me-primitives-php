<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Failure;

final readonly class SetupDiagnostic
{
    public const int MAX_ID_BYTES = 64;
    public const int MAX_ORDINAL = 65535;

    /** @var list<string> */
    private const array ALLOWED_FIELDS = [
        'identifier',
        'p2pkhVersionHex',
        'p2shVersionHex',
        'segwitHrp',
        'p2pkhPublicVersionHex',
        'p2shP2wpkhPublicVersionHex',
        'p2wpkhPublicVersionHex',
        'networks',
        'providerBindings',
        'entries',
    ];

    private function __construct(
        public string $code,
        public ?string $field,
        public ?int $entryIndex,
        public ?int $duplicateEntryIndex,
    ) {}

    /**
     * Invalid $code falls back to 'invalid-definition'; out-of-range ordinals or non-allowlisted fields sanitize to null.
     */
    public static function create(
        #[\SensitiveParameter]
        string $code = 'invalid-definition',
        #[\SensitiveParameter]
        ?string $field = null,
        #[\SensitiveParameter]
        ?int $entryIndex = null,
        #[\SensitiveParameter]
        ?int $duplicateEntryIndex = null,
    ): self {
        $safeCode = preg_match('/\A[a-z0-9._:-]{1,64}\z/', $code) === 1
            ? $code
            : 'invalid-definition';
        $safeField = ($field !== null && in_array($field, self::ALLOWED_FIELDS, true))
            ? $field
            : null;
        $safeEntry = ($entryIndex !== null && $entryIndex >= 1 && $entryIndex <= self::MAX_ORDINAL)
            ? $entryIndex
            : null;
        $safeDupEntry = ($duplicateEntryIndex !== null && $duplicateEntryIndex >= 1 && $duplicateEntryIndex <= self::MAX_ORDINAL)
            ? $duplicateEntryIndex
            : null;

        return new self(
            $safeCode,
            $safeField,
            $safeEntry,
            $safeDupEntry,
        );
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('SetupDiagnostic cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('SetupDiagnostic cannot be unserialized.');
    }
}
