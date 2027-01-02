<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class StepInspectionView
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';
    private const int MAX_IDENTIFIER_BYTES = 64;
    private const string CONTRACT_OR_LABEL_PATTERN = '/\A[\x21-\x7e]{1,255}\z/';

    public int $index;
    /** @var list<string> */
    public array $occurrencePath;
    public string $capability;
    public StepOwnership $ownership;
    public SecurityTier $securityTier;
    /** @var list<string> */
    public array $providerContracts;
    /** @var array<string, string> */
    public array $providerLabels;
    /** @var array<string, PortOrigin> */
    public array $inputs;
    /** @var array<string, PortOrigin> */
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
        StepOwnership $ownership,
        SecurityTier $securityTier,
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
        if ($ownership === StepOwnership::DELEGATED && $cleanContracts === []) {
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
        $this->securityTier = $securityTier;
        $this->providerContracts = $cleanContracts;
        $this->providerLabels = $cleanLabels;
        $this->inputs = self::validateOriginMap($inputs);
        $this->parameters = self::validateOriginMap($parameters);
        $this->outputs = $cleanOutputs;
    }

    private static function isValidIdentifier(string $value): bool
    {
        return strlen($value) <= self::MAX_IDENTIFIER_BYTES
            && preg_match(self::IDENTIFIER_PATTERN, $value) === 1;
    }

    /**
     * @param array<mixed> $map
     * @return array<string, PortOrigin>
     */
    private static function validateOriginMap(array $map): array
    {
        $clean = [];
        foreach ($map as $port => $origin) {
            if (!is_string($port) || !self::isValidIdentifier($port) || !$origin instanceof PortOrigin) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $clean[$port] = $origin;
        }

        return $clean;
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
}
