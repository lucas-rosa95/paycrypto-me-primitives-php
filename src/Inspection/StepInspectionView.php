<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class StepInspectionView implements \Serializable
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';

    public int $index;
    /** @var list<string> */
    public array $occurrencePath;
    public string $capability;
    public string $ownership;
    public string $securityTier;
    /** @var list<string> */
    public array $providerContracts;
    /** @var array<string, string> */
    public array $providerLabels;
    /** @var array<string, array<string, mixed>> */
    public array $inputs;
    /** @var array<string, array<string, mixed>> */
    public array $parameters;
    /** @var list<string> */
    public array $outputs;

    /**
     * @param array<mixed> $occurrencePath
     * @param array<mixed> $providerContracts
     * @param array<mixed> $providerLabels
     * @param array<mixed> $inputs
     * @param array<mixed> $parameters
     * @param array<mixed> $outputs
     */
    public function __construct(
        int $index,
        array $occurrencePath,
        string $capability,
        string $ownership,
        string $securityTier,
        array $providerContracts,
        array $providerLabels,
        array $inputs,
        array $parameters,
        array $outputs,
    ) {
        if (
            $index < 0
            || $occurrencePath === []
            || !array_is_list($occurrencePath)
            || preg_match(self::IDENTIFIER_PATTERN, $capability) !== 1
            || ($ownership !== 'owned' && $ownership !== 'delegated')
            || $securityTier !== 'PUBLIC_ONLY'
            || !array_is_list($providerContracts)
            || $outputs === []
            || !array_is_list($outputs)
        ) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $cleanPath = [];
        foreach ($occurrencePath as $seg) {
            if (!is_string($seg) || preg_match(self::IDENTIFIER_PATTERN, $seg) !== 1) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanPath[] = $seg;
        }

        $cleanContracts = [];
        foreach ($providerContracts as $contract) {
            if (!is_string($contract) || $contract === '') {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanContracts[] = $contract;
        }

        $cleanLabels = [];
        foreach ($providerLabels as $contract => $label) {
            if (!is_string($contract) || $contract === '' || !is_string($label) || $label === '') {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanLabels[$contract] = $label;
        }

        $cleanOutputs = [];
        foreach ($outputs as $port) {
            if (!is_string($port) || preg_match(self::IDENTIFIER_PATTERN, $port) !== 1) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanOutputs[] = $port;
        }

        $this->index = $index;
        $this->occurrencePath = $cleanPath;
        $this->capability = $capability;
        $this->ownership = $ownership;
        $this->securityTier = 'PUBLIC_ONLY';
        $this->providerContracts = $cleanContracts;
        $this->providerLabels = $cleanLabels;
        $this->inputs = self::detachOriginMap($inputs);
        $this->parameters = self::detachOriginMap($parameters);
        $this->outputs = $cleanOutputs;
    }

    /**
     * @param array<mixed> $map
     * @return array<string, array<string, mixed>>
     */
    private static function detachOriginMap(array $map): array
    {
        $active = [];
        $clean = [];
        foreach ($map as $port => $desc) {
            if (!is_string($port) || preg_match(self::IDENTIFIER_PATTERN, $port) !== 1 || !is_array($desc) || $desc === []) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $ref = \ReflectionReference::fromArrayElement($map, $port);
            $rid = null;
            if ($ref !== null) {
                $rid = $ref->getId();
                $active[$rid] = true;
            }
            /** @var array<string, mixed> $detachedDesc */
            $detachedDesc = self::detachScalarTree($desc, $active, 0, true);
            if ($rid !== null) {
                unset($active[$rid]);
            }
            $clean[$port] = $detachedDesc;
        }

        return $clean;
    }

    /**
     * @param array<string, true> $active
     */
    private static function detachScalarTree(
        mixed $node,
        array &$active,
        int $depth,
        bool $requireStringKeys = false,
    ): mixed {
        if ($depth > 32) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
        if (is_array($node)) {
            $copy = [];
            foreach ($node as $k => $v) {
                if ($requireStringKeys && (!is_string($k) || $k === '')) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $ref = \ReflectionReference::fromArrayElement($node, $k);
                $rid = null;
                if ($ref !== null) {
                    $rid = $ref->getId();
                    if (isset($active[$rid])) {
                        throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                    }
                    $active[$rid] = true;
                }
                $copy[$k] = self::detachScalarTree($v, $active, $depth + 1);
                if ($rid !== null) {
                    unset($active[$rid]);
                }
            }

            return $copy;
        }
        if (is_string($node) || is_int($node) || is_bool($node) || $node === null) {
            return $node;
        }

        throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('StepInspectionView cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('StepInspectionView cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('StepInspectionView cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('StepInspectionView cannot be unserialized.');
    }
}
