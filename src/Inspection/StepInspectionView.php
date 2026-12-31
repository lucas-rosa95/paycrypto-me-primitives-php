<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class StepInspectionView implements \Serializable
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';
    private const int MAX_IDENTIFIER_BYTES = 64;
    private const string CONTRACT_OR_LABEL_PATTERN = '/\A[\x21-\x7e]{1,255}\z/';
    private const string CONTROL_CHAR_PATTERN = '/[\x00-\x1f\x7f]/';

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
            || !self::isValidIdentifier($capability)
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
            if (!is_string($seg) || !self::isValidIdentifier($seg)) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanPath[] = $seg;
        }

        $cleanContracts = [];
        /** @var array<string, true> $seenContracts */
        $seenContracts = [];
        foreach ($providerContracts as $contract) {
            if (
                !is_string($contract)
                || preg_match(self::CONTRACT_OR_LABEL_PATTERN, $contract) !== 1
                || isset($seenContracts[$contract])
            ) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $seenContracts[$contract] = true;
            $cleanContracts[] = $contract;
        }
        if ($ownership === 'delegated' && $cleanContracts === []) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $cleanLabels = [];
        foreach ($providerLabels as $contract => $label) {
            if (
                !is_string($contract)
                || preg_match(self::CONTRACT_OR_LABEL_PATTERN, $contract) !== 1
                || !is_string($label)
                || preg_match(self::CONTRACT_OR_LABEL_PATTERN, $label) !== 1
            ) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanLabels[$contract] = $label;
        }
        if (count($cleanLabels) !== count($cleanContracts)) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
        foreach ($cleanContracts as $contract) {
            if (!isset($cleanLabels[$contract])) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
        }

        $cleanOutputs = [];
        /** @var array<string, true> $seenOutputs */
        $seenOutputs = [];
        foreach ($outputs as $port) {
            if (!is_string($port) || !self::isValidIdentifier($port) || isset($seenOutputs[$port])) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $seenOutputs[$port] = true;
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

    private static function isValidIdentifier(string $value): bool
    {
        return strlen($value) <= self::MAX_IDENTIFIER_BYTES
            && preg_match(self::IDENTIFIER_PATTERN, $value) === 1;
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
            if (!is_string($port) || !self::isValidIdentifier($port) || !is_array($desc) || $desc === []) {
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
                if ($requireStringKeys && !is_string($k)) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                if (is_string($k) && ($k === '' || preg_match(self::CONTROL_CHAR_PATTERN, $k) === 1)) {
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
