<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Immutable typed internal origin value object parsed once from raw flow declarations
 * or compact encoded route origins.
 *
 * @internal
 */
final readonly class OriginRef
{
    /**
     * @param 'input'|'parameter'|'step'|'projection' $kind
     */
    private function __construct(
        public string $kind,
        public ?string $name,
        public ?string $output,
        public ?self $base,
        public ?string $field,
    ) {}

    public static function input(string $name): self
    {
        return new self('input', $name, null, null, null);
    }

    public static function parameter(string $name): self
    {
        return new self('parameter', $name, null, null, null);
    }

    public static function step(string $name, string $output): self
    {
        return new self('step', $name, $output, null, null);
    }

    public static function projection(self $base, string $field): self
    {
        return new self('projection', null, null, $base, $field);
    }

    /**
     * Parses and validates a raw flow reference declaration once.
     */
    public static function fromRaw(mixed $ref): self
    {
        if (!is_array($ref)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-source-ref');
        }
        $refCount = count($ref);
        if (isset($ref['input']) && $refCount === 1) {
            return self::input(CoreIdentifiers::validateIdentifier($ref['input'], 'invalid-port-name'));
        }
        if (isset($ref['parameter']) && $refCount === 1) {
            return self::parameter(CoreIdentifiers::validateIdentifier($ref['parameter'], 'invalid-port-name'));
        }
        if (isset($ref['step'], $ref['output']) && $refCount === 2) {
            return self::step(
                CoreIdentifiers::validateIdentifier($ref['step'], 'invalid-step-id'),
                CoreIdentifiers::validateIdentifier($ref['output'], 'invalid-port-name'),
            );
        }
        if (isset($ref['from'], $ref['field']) && $refCount === 2) {
            $base = self::fromRaw($ref['from']);
            if ($base->kind === 'projection') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nested-projection');
            }

            return self::projection(
                $base,
                CoreIdentifiers::validateIdentifier($ref['field'], 'invalid-field-name'),
            );
        }

        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-shape');
    }

    /**
     * Parses a compact encoded route origin (`i<port>`, `p<port>`, `o<nodeKey>\0<port>`, `f<base>\0<field>`).
     */
    public static function fromEncoded(string $origin): self
    {
        if ($origin === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-origin-tag');
        }
        $tag = $origin[0];
        if ($tag === 'i') {
            return self::input(substr($origin, 1));
        }
        if ($tag === 'p') {
            return self::parameter(substr($origin, 1));
        }
        if ($tag === 'o') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-origin-tag');
            }

            return self::step(substr($origin, 1, $last - 1), substr($origin, $last + 1));
        }
        if ($tag === 'f') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-origin-tag');
            }

            return self::projection(
                self::fromEncoded(substr($origin, 1, $last - 1)),
                substr($origin, $last + 1),
            );
        }

        throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-origin-tag');
    }

    public function toEncoded(): string
    {
        return match ($this->kind) {
            'input' => 'i' . ($this->name ?? ''),
            'parameter' => 'p' . ($this->name ?? ''),
            'step' => 'o' . ($this->name ?? '') . "\0" . ($this->output ?? ''),
            'projection' => 'f' . ($this->base !== null ? $this->base->toEncoded() : '') . "\0" . ($this->field ?? ''),
        };
    }

    /**
     * Streams canonical digest bytes matching the pinned catalogue digest format.
     */
    public function updateHash(\HashContext $ctx): void
    {
        if ($this->kind === 'input') {
            hash_update($ctx, "input\0" . ($this->name ?? '') . "\0");

            return;
        }
        if ($this->kind === 'parameter') {
            hash_update($ctx, "parameter\0" . ($this->name ?? '') . "\0");

            return;
        }
        if ($this->kind === 'step') {
            hash_update($ctx, "output\0" . ($this->name ?? '') . "\0" . ($this->output ?? '') . "\0");

            return;
        }
        hash_update($ctx, "field\0");
        if ($this->base !== null) {
            $this->base->updateHash($ctx);
        }
        hash_update($ctx, ($this->field ?? '') . "\0");
    }

    /**
     * Canonical array form expected by StepInspectionView, RouteInspectionView, and inspection mappers.
     *
     * @return array<string, mixed>
     */
    public function toInspectionArray(): array
    {
        return match ($this->kind) {
            'input' => ['kind' => 'input', 'port' => $this->name ?? ''],
            'parameter' => ['kind' => 'parameter', 'port' => $this->name ?? ''],
            'step' => [
                'kind' => 'output',
                'at' => explode("\0", $this->name ?? ''),
                'port' => $this->output ?? '',
            ],
            'projection' => [
                'kind' => 'field',
                'from' => $this->base !== null ? $this->base->toInspectionArray() : ['kind' => 'unknown'],
                'field' => $this->field ?? '',
            ],
        };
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
