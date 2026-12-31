<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Failure;

final readonly class SetupDiagnostic implements \Serializable
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';

    public const int MAX_ID_BYTES = 64;
    public const int MAX_OCCURRENCE_SEGMENTS = 16;
    public const int MAX_ORDINAL = 65535;

    /** @var list<string> */
    public const array ALLOWED_FIELDS = [
        'id',
        'contract',
        'inputs',
        'parameters',
        'outputs',
        'steps',
        'target',
        'set',
        'at',
        'composition',
        'root',
        'targets',
        'limits',
        'protocolId',
        'revisionId',
        'maxSecurityTier',
        'networkSchema',
        'networks',
        'capabilities',
        'contracts',
        'projections',
        'flows',
        'routeSpecs',
        'requiredProviderContracts',
        'preludeLabel',
        'assemblyLimits',
        'providerBindings',
        'entries',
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
     * All parameters are native `mixed` to prevent weak-caller coercion (e.g. 123 -> '123', "2" -> 2).
     * Invalid/non-string $code falls back to 'invalid-definition'; invalid optional fields sanitize to null.
     */
    public static function create(
        #[\SensitiveParameter]
        mixed $code = 'invalid-definition',
        #[\SensitiveParameter]
        mixed $compositionId = null,
        #[\SensitiveParameter]
        mixed $field = null,
        #[\SensitiveParameter]
        mixed $entryIndex = null,
        #[\SensitiveParameter]
        mixed $duplicateEntryIndex = null,
        #[\SensitiveParameter]
        mixed $stepOrdinal = null,
        #[\SensitiveParameter]
        mixed $occurrencePath = null,
        #[\SensitiveParameter]
        mixed $bindingSetId = null,
        #[\SensitiveParameter]
        mixed $rootCompositionId = null,
    ): self {
        $safeCode = (is_string($code) && preg_match('/\A[a-z0-9._:-]{1,64}\z/', $code) === 1)
            ? $code
            : 'invalid-definition';
        $safeField = (is_string($field) && in_array($field, self::ALLOWED_FIELDS, true))
            ? $field
            : null;
        $safeEntry = (is_int($entryIndex) && $entryIndex >= 1 && $entryIndex <= self::MAX_ORDINAL)
            ? $entryIndex
            : null;
        $safeDupEntry = (is_int($duplicateEntryIndex) && $duplicateEntryIndex >= 1 && $duplicateEntryIndex <= self::MAX_ORDINAL)
            ? $duplicateEntryIndex
            : null;
        $safeStep = (is_int($stepOrdinal) && $stepOrdinal >= 1 && $stepOrdinal <= self::MAX_ORDINAL)
            ? $stepOrdinal
            : null;

        $safeOcc = null;
        if (
            is_array($occurrencePath)
            && array_is_list($occurrencePath)
            && $occurrencePath !== []
            && count($occurrencePath) <= self::MAX_OCCURRENCE_SEGMENTS
        ) {
            $cleanOcc = [];
            $allValid = true;
            foreach ($occurrencePath as $seg) {
                $cleanSeg = self::sanitizeIdentifier($seg);
                if ($cleanSeg === null) {
                    $allValid = false;
                    break;
                }
                $cleanOcc[] = $cleanSeg;
            }
            if ($allValid) {
                $safeOcc = $cleanOcc;
            }
        }

        return new self(
            $safeCode,
            self::sanitizeIdentifier($compositionId),
            $safeField,
            $safeEntry,
            $safeDupEntry,
            $safeStep,
            $safeOcc,
            self::sanitizeIdentifier($bindingSetId),
            self::sanitizeIdentifier($rootCompositionId),
        );
    }

    private static function sanitizeIdentifier(
        #[\SensitiveParameter]
        mixed $val,
    ): ?string {
        if (!is_string($val) || $val === '' || strlen($val) > self::MAX_ID_BYTES) {
            return null;
        }

        return preg_match(self::IDENTIFIER_PATTERN, $val) === 1 ? $val : null;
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

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('SetupDiagnostic cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('SetupDiagnostic cannot be unserialized.');
    }
}
