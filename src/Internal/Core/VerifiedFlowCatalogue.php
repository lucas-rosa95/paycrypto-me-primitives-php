<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class VerifiedFlowCatalogue
{
    /** @var array<string, true> */
    private const array ALLOWED_FLOW_KEYS = [
        'id' => true,
        'contract' => true,
        'steps' => true,
        'outputs' => true,
    ];

    /** @var array<string, true> */
    private const array ALLOWED_STEP_KEYS = [
        'id' => true,
        'inputs' => true,
        'parameters' => true,
        'capability' => true,
        'composition' => true,
        'intent' => true,
    ];

    /**
     * @param array<string, ProtocolNetworkDefinition> $networksById
     * @param array<string, array<string, mixed>> $indexedFlows
     * @param array<string, array<string, string>> $projections
     */
    private function __construct(
        public ProtocolPack $pack,
        public string $catalogueDigest,
        public array $networksById,
        public array $indexedFlows,
        public array $projections,
    ) {}

    public static function fromPack(ProtocolPack $pack, ?AssemblyLimits $limits = null): self
    {
        $effectiveLimits = $limits ?? AssemblyLimits::defaultLimits();

        if ($pack->flows === [] || !array_is_list($pack->flows)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flows-not-nonempty-list');
        }
        if (count($pack->flows) > $effectiveLimits->maxFlows) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }

        // 1. Validate security tiers on all pack contracts and capabilities against pack maxSecurityTier.
        foreach ($pack->contracts as $contract) {
            foreach ($contract->inputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
            foreach ($contract->outputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
        }
        foreach ($pack->capabilities as $cap) {
            if ($cap->securityTier->exceeds($pack->maxSecurityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
            }
            foreach ($cap->inputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
            foreach ($cap->outputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
        }

        // 2. Index networks (unique identifiers).
        $networksById = [];
        foreach ($pack->networks as $net) {
            if (isset($networksById[$net->identifier])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-network');
            }
            $networksById[$net->identifier] = $net;
        }

        // 3. Validate & hash flows ONCE in declaration order, retaining the already-detached raw flow arrays.
        $indexedFlows = [];
        $digestCtx = hash_init('sha256');
        hash_update($digestCtx, $pack->protocolId . "\0" . $pack->revisionId . "\0");
        foreach ($pack->flows as $flowIdx => $rawFlow) {
            $entryOrdinal = $flowIdx + 1;
            $flow = self::validateFlow($rawFlow, $pack->contracts, $effectiveLimits->maxStepsPerFlow, $entryOrdinal);
            /** @var string $id */
            $id = $flow['id'];
            if (isset($indexedFlows[$id])) {
                // Collision-only linear scan for first 1-based entry index (zero happy-path cost).
                $firstIdx = array_search($id, array_keys($indexedFlows), true);

                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'duplicate-flow',
                    SetupDiagnostic::create(
                        code: 'duplicate-flow',
                        compositionId: $id,
                        field: 'id',
                        entryIndex: is_int($firstIdx) ? $firstIdx + 1 : 1,
                        duplicateEntryIndex: $entryOrdinal,
                    ),
                );
            }
            $indexedFlows[$id] = $flow;
            self::hashFlow($digestCtx, $flow);
        }
        $catalogueDigest = hash_final($digestCtx);

        // 4. Build combined projection map (pack projections + network schema projected fields).
        $projections = $pack->projections;
        if ($pack->networkSchema->projectedParameterTypes !== []) {
            $existingNetProj = $projections['network-context'] ?? [];
            $projections['network-context'] = $existingNetProj + $pack->networkSchema->projectedParameterTypes;
        }

        return new self($pack, $catalogueDigest, $networksById, $indexedFlows, $projections);
    }

    /**
     * Validates a raw C2 flow declaration in exact parse order without materializing a duplicate
     * normalized flow tree; returns the validated raw flow array (already reference-detached by ProtocolPack).
     *
     * @param array<string, ContractSpec> $contracts
     * @return array<string, mixed>
     */
    private static function validateFlow(mixed $rawFlow, array $contracts, int $maxSteps, int $entryOrdinal = 1): array
    {
        if (!is_array($rawFlow)) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'flow-not-array',
                SetupDiagnostic::create(code: 'flow-not-array', entryIndex: $entryOrdinal),
            );
        }
        $rawId = $rawFlow['id'] ?? null;
        try {
            $flowId = CoreIdentifiers::validateIdentifier($rawId, 'invalid-flow-id');
        } catch (CoreException) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'invalid-flow-id',
                SetupDiagnostic::create(
                    code: 'invalid-flow-id',
                    compositionId: is_string($rawId) ? $rawId : null,
                    field: 'id',
                    entryIndex: $entryOrdinal,
                ),
            );
        }
        foreach (array_keys($rawFlow) as $flowKey) {
            if (!is_string($flowKey) || !isset(self::ALLOWED_FLOW_KEYS[$flowKey])) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'unknown-flow-field',
                    SetupDiagnostic::create(
                        code: 'unknown-flow-field',
                        compositionId: $flowId,
                        entryIndex: $entryOrdinal,
                    ),
                );
            }
        }
        $contractId = CoreIdentifiers::validateIdentifier($rawFlow['contract'] ?? null, 'invalid-contract-id');
        if (!isset($contracts[$contractId])) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'unknown-contract',
                SetupDiagnostic::create(code: 'unknown-contract', compositionId: $flowId, field: 'contract', entryIndex: $entryOrdinal),
            );
        }
        $steps = $rawFlow['steps'] ?? null;
        if (!is_array($steps) || !array_is_list($steps)) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'steps-not-list',
                SetupDiagnostic::create(code: 'steps-not-list', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal),
            );
        }
        if (count($steps) > $maxSteps) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'resource-limit-exceeded',
                SetupDiagnostic::create(code: 'resource-limit-exceeded', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal),
            );
        }
        $seenSteps = [];
        foreach ($steps as $stepIdx => $rawStep) {
            $stepOrdinal = $stepIdx + 1;
            if (!is_array($rawStep)) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'step-not-array',
                    SetupDiagnostic::create(code: 'step-not-array', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            foreach (array_keys($rawStep) as $stepKey) {
                if (!is_string($stepKey) || !isset(self::ALLOWED_STEP_KEYS[$stepKey])) {
                    throw new CoreException(
                        CoreFailureReason::INVALID_DEFINITION,
                        'unknown-step-field',
                        SetupDiagnostic::create(
                            code: 'unknown-step-field',
                            compositionId: $flowId,
                            field: 'steps',
                            entryIndex: $entryOrdinal,
                            stepOrdinal: $stepOrdinal,
                        ),
                    );
                }
            }
            if (!array_key_exists('inputs', $rawStep) || !is_array($rawStep['inputs'])
                || !array_key_exists('parameters', $rawStep) || !is_array($rawStep['parameters'])
            ) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'invalid-step-bindings',
                    SetupDiagnostic::create(code: 'invalid-step-bindings', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            $stepId = CoreIdentifiers::validateIdentifier($rawStep['id'] ?? null, 'invalid-step-id');
            if (isset($seenSteps[$stepId])) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'duplicate-step',
                    SetupDiagnostic::create(code: 'duplicate-step', compositionId: $flowId, field: 'id', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            $seenSteps[$stepId] = true;

            $kinds = 0;
            foreach (['capability', 'composition', 'intent'] as $k) {
                if (array_key_exists($k, $rawStep)) {
                    ++$kinds;
                    CoreIdentifiers::validateIdentifier($rawStep[$k], 'invalid-step-target');
                }
            }
            if ($kinds !== 1) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-kind');
            }
            self::validateBindings($rawStep['inputs']);
            self::validateBindings($rawStep['parameters']);
        }

        $outputs = $rawFlow['outputs'] ?? null;
        self::validateBindings($outputs);
        if (!is_array($outputs) || $outputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flow-outputs-empty');
        }

        /** @var array<string, mixed> $rawFlow */
        return $rawFlow;
    }

    private static function validateBindings(mixed $raw): void
    {
        if (!is_array($raw)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'bindings-not-array');
        }
        if ($raw === []) {
            return;
        }
        if (array_is_list($raw)) {
            $seen = [];
            foreach ($raw as $entry) {
                if (!is_array($entry) || count($entry) !== 1) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-binding-entry');
                }
                $port = array_key_first($entry);
                $pName = CoreIdentifiers::validateIdentifier($port, 'invalid-port-name');
                if (isset($seen[$pName])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-port-binding');
                }
                $seen[$pName] = true;
                self::validateRefKind($entry[$port]);
            }
        } else {
            foreach ($raw as $port => $ref) {
                CoreIdentifiers::validateIdentifier($port, 'invalid-port-name');
                self::validateRefKind($ref);
            }
        }
    }

    private static function validateRefKind(mixed $ref): string
    {
        if (!is_array($ref)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-source-ref');
        }
        if (isset($ref['input']) && count($ref) === 1) {
            CoreIdentifiers::validateIdentifier($ref['input'], 'invalid-port-name');

            return 'input';
        }
        if (isset($ref['parameter']) && count($ref) === 1) {
            CoreIdentifiers::validateIdentifier($ref['parameter'], 'invalid-port-name');

            return 'parameter';
        }
        if (isset($ref['step'], $ref['output']) && count($ref) === 2) {
            CoreIdentifiers::validateIdentifier($ref['step'], 'invalid-step-id');
            CoreIdentifiers::validateIdentifier($ref['output'], 'invalid-port-name');

            return 'output';
        }
        if (isset($ref['from'], $ref['field']) && count($ref) === 2) {
            $innerKind = self::validateRefKind($ref['from']);
            if ($innerKind === 'field') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'nested-projection');
            }
            CoreIdentifiers::validateIdentifier($ref['field'], 'invalid-field-name');

            return 'field';
        }

        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-shape');
    }

    /** @param array<string, mixed> $flow */
    private static function hashFlow(\HashContext $ctx, array $flow): void
    {
        /** @var string $flowId */
        $flowId = $flow['id'];
        /** @var string $contractId */
        $contractId = $flow['contract'];
        /** @var list<array<string, mixed>> $steps */
        $steps = $flow['steps'];
        /** @var array<mixed> $outputs */
        $outputs = $flow['outputs'];

        hash_update($ctx, "F\0" . $flowId . "\0" . $contractId . "\0" . count($steps) . "\0" . count($outputs) . "\0");
        foreach ($steps as $step) {
            if (isset($step['capability'])) {
                $kind = 'capability';
            } elseif (isset($step['composition'])) {
                $kind = 'composition';
            } else {
                $kind = 'intent';
            }
            /** @var string $stepId */
            $stepId = $step['id'];
            /** @var string $target */
            $target = $step[$kind];
            /** @var array<mixed> $inputs */
            $inputs = $step['inputs'];
            /** @var array<mixed> $params */
            $params = $step['parameters'];
            hash_update($ctx, "S\0" . $stepId . "\0" . $kind . "\0" . $target . "\0" . count($inputs) . "\0" . count($params) . "\0");
            self::hashBindings($ctx, 'I', $inputs);
            self::hashBindings($ctx, 'P', $params);
        }
        self::hashBindings($ctx, 'O', $outputs);
    }

    /** @param array<mixed> $raw */
    private static function hashBindings(\HashContext $ctx, string $prefix, array $raw): void
    {
        if ($raw === []) {
            return;
        }
        if (array_is_list($raw)) {
            foreach ($raw as $entry) {
                /** @var array<string, mixed> $entry */
                $port = (string) array_key_first($entry);
                hash_update($ctx, $prefix . "\0" . $port . "\0");
                /** @var array<string, mixed> $ref */
                $ref = $entry[$port];
                self::hashRawRef($ctx, $ref);
            }

            return;
        }
        foreach ($raw as $port => $ref) {
            hash_update($ctx, $prefix . "\0" . (string) $port . "\0");
            /** @var array<string, mixed> $ref */
            self::hashRawRef($ctx, $ref);
        }
    }

    /** @param array<string, mixed> $ref */
    private static function hashRawRef(\HashContext $ctx, array $ref): void
    {
        if (isset($ref['input']) && is_string($ref['input']) && count($ref) === 1) {
            hash_update($ctx, "input\0" . $ref['input'] . "\0");

            return;
        }
        if (isset($ref['parameter']) && is_string($ref['parameter']) && count($ref) === 1) {
            hash_update($ctx, "parameter\0" . $ref['parameter'] . "\0");

            return;
        }
        if (isset($ref['step'], $ref['output']) && is_string($ref['step']) && is_string($ref['output']) && count($ref) === 2) {
            hash_update($ctx, "output\0" . $ref['step'] . "\0" . $ref['output'] . "\0");

            return;
        }
        if (isset($ref['from'], $ref['field']) && is_array($ref['from']) && is_string($ref['field']) && count($ref) === 2) {
            hash_update($ctx, "field\0");
            /** @var array<string, mixed> $fromRef */
            $fromRef = $ref['from'];
            self::hashRawRef($ctx, $fromRef);
            hash_update($ctx, $ref['field'] . "\0");

            return;
        }

        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-kind');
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
