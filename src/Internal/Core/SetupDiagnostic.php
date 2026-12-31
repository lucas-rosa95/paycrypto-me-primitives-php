<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Closed, bounded, validated setup diagnostic DTO.
 * - Populated lazily ONLY on setup-time INVALID_DEFINITION failures (structurally null on runtime errors).
 * - Rejects unvalidated identifiers, oversized strings (> 64 B), control characters / CRLF, and unknown fields
 *   before storing them, preventing accidental secret echo or log injection.
 *
 * @internal
 */
final readonly class SetupDiagnostic
{
    public const int MAX_ID_BYTES = 64;
    public const int MAX_OCCURRENCE_SEGMENTS = 16;
    public const int MAX_ORDINAL = 65535;
    /** @var array<string, true> */
    public const array ALLOWED_FIELDS = [
        'id' => true,
        'contract' => true,
        'inputs' => true,
        'parameters' => true,
        'outputs' => true,
        'steps' => true,
        'target' => true,
        'set' => true,
        'at' => true,
        'composition' => true,
        'root' => true,
        'targets' => true,
        'limits' => true,
    ];

    /** @param ?list<string> $occurrencePath */
    private function __construct(
        public string $code,
        public ?string $compositionId,
        public ?string $field,
        public ?int $entryIndex,
        public ?int $duplicateEntryIndex,
        public ?int $stepOrdinal,
        public ?array $occurrencePath,
        public ?string $bindingSetId,
        public ?string $rootCompositionId,
    ) {}

    /**
     * @param ?array<mixed> $occurrencePath
     */
    public static function create(
        #[\SensitiveParameter]
        string $code,
        #[\SensitiveParameter]
        ?string $compositionId = null,
        #[\SensitiveParameter]
        ?string $field = null,
        ?int $entryIndex = null,
        ?int $duplicateEntryIndex = null,
        ?int $stepOrdinal = null,
        #[\SensitiveParameter]
        ?array $occurrencePath = null,
        #[\SensitiveParameter]
        ?string $bindingSetId = null,
        #[\SensitiveParameter]
        ?string $rootCompositionId = null,
    ): self {
        $safeCode = preg_match('/\A[a-z0-9._:-]{1,64}\z/', $code) === 1 ? $code : 'invalid-definition';
        $safeField = ($field !== null && isset(self::ALLOWED_FIELDS[$field])) ? $field : null;
        $safeEntry = ($entryIndex !== null && $entryIndex >= 1 && $entryIndex <= self::MAX_ORDINAL) ? $entryIndex : null;
        $safeDupEntry = ($duplicateEntryIndex !== null && $duplicateEntryIndex >= 1 && $duplicateEntryIndex <= self::MAX_ORDINAL) ? $duplicateEntryIndex : null;
        $safeStep = ($stepOrdinal !== null && $stepOrdinal >= 1 && $stepOrdinal <= self::MAX_ORDINAL) ? $stepOrdinal : null;

        $safeOcc = null;
        if ($occurrencePath !== null && array_is_list($occurrencePath) && count($occurrencePath) > 0 && count($occurrencePath) <= self::MAX_OCCURRENCE_SEGMENTS) {
            $cleanOcc = [];
            $allValid = true;
            foreach ($occurrencePath as $seg) {
                $s = is_string($seg) ? self::safeIdentifier($seg) : null;
                if ($s === null) {
                    $allValid = false;
                    break;
                }
                $cleanOcc[] = $s;
            }
            if ($allValid) {
                $safeOcc = $cleanOcc;
            }
        }

        return new self(
            $safeCode,
            self::safeIdentifier($compositionId),
            $safeField,
            $safeEntry,
            $safeDupEntry,
            $safeStep,
            $safeOcc,
            self::safeIdentifier($bindingSetId),
            self::safeIdentifier($rootCompositionId),
        );
    }

    private static function safeIdentifier(#[\SensitiveParameter] ?string $val): ?string
    {
        if ($val === null || $val === '' || strlen($val) > self::MAX_ID_BYTES) {
            return null;
        }

        return preg_match(CoreIdentifiers::IDENTIFIER_PATTERN, $val) === 1 ? $val : null;
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}
