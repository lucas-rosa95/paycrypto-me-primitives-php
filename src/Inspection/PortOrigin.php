<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class PortOrigin
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';
    private const int MAX_IDENTIFIER_BYTES = 64;
    private const int MAX_PROJECTION_DEPTH = 32;

    /**
     * @param ?list<string> $occurrencePath
     */
    private function __construct(
        public PortOriginKind $kind,
        public ?string $port,
        public ?array $occurrencePath,
        public ?self $source,
        public ?string $field,
    ) {}

    /**
     * @throws PrimitivesException INTERNAL_FAILURE when $port is not a valid identifier.
     */
    public static function input(string $port): self
    {
        if (!self::isValidIdentifier($port)) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return new self(PortOriginKind::INPUT, $port, null, null, null);
    }

    /**
     * @throws PrimitivesException INTERNAL_FAILURE when $port is not a valid identifier.
     */
    public static function parameter(string $port): self
    {
        if (!self::isValidIdentifier($port)) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        return new self(PortOriginKind::PARAMETER, $port, null, null, null);
    }

    /**
     * @param list<string> $occurrencePath
     * @throws PrimitivesException INTERNAL_FAILURE when $occurrencePath or $port is invalid.
     */
    public static function stepOutput(array $occurrencePath, string $port): self
    {
        if (!self::isValidIdentifier($port)) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $cleanPath = self::validateOccurrencePath($occurrencePath);

        return new self(PortOriginKind::STEP_OUTPUT, $port, $cleanPath, null, null);
    }

    /**
     * @throws PrimitivesException INTERNAL_FAILURE when $field is invalid or projection depth exceeds 32.
     */
    public static function fieldProjection(self $source, string $field): self
    {
        if (!self::isValidIdentifier($field)) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $depth = 1;
        $cursor = $source;
        while ($cursor->source !== null) {
            ++$depth;
            if ($depth > self::MAX_PROJECTION_DEPTH) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cursor = $cursor->source;
        }

        return new self(PortOriginKind::FIELD_PROJECTION, null, null, $source, $field);
    }

    /**
     * @param array<mixed> $occurrencePath
     * @return non-empty-list<string>
     */
    private static function validateOccurrencePath(array $occurrencePath): array
    {
        if ($occurrencePath === [] || !array_is_list($occurrencePath)) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $cleanPath = [];
        foreach ($occurrencePath as $segment) {
            if (!is_string($segment) || !self::isValidIdentifier($segment)) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanPath[] = $segment;
        }

        return $cleanPath;
    }

    private static function isValidIdentifier(string $value): bool
    {
        return strlen($value) <= self::MAX_IDENTIFIER_BYTES
            && preg_match(self::IDENTIFIER_PATTERN, $value) === 1;
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('PortOrigin cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('PortOrigin cannot be unserialized.');
    }
}
