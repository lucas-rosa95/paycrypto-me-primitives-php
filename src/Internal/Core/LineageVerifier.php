<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Multi-input DAG lineage, field projection, SecurityTier, and contract export verifier.
 *
 * @internal
 */
final readonly class LineageVerifier
{
    /**
     * @param list<array{0: string, 1: string, 2: list<string>, 3: list<string>}> $nodes
     * @param array<string, string> $exports
     * @param array<string, CapabilityDescriptor> $capabilities
     * @param array<string, array<string, string>> $projections
     */
    public static function verifyRouteLineage(
        array $nodes,
        array $exports,
        ContractSpec $contract,
        array $capabilities,
        array $projections,
        string $policy,
        SecurityTier $maxSecurityTier,
    ): void {
        /** @var array<string, LineageFact> $rootInputFacts */
        $rootInputFacts = [];
        $rootInputIds = [];
        foreach ($contract->inputs as $port => $semType) {
            $tier = $contract->inputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
            if ($tier->exceeds($maxSecurityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
            }
            $originId = 'in:' . $port;
            $rootInputIds[$port] = $originId;
            $rootInputFacts[$port] = new LineageFact(
                type: $semType,
                originId: $originId,
                sourceOrigins: [$originId],
                networkOrigins: [],
                sensitivity: $tier,
                subjectType: $contract->inputRequiredSubjects[$port] ?? null,
            );
        }

        /** @var array<string, LineageFact> $rootParamFacts */
        $rootParamFacts = [];
        $rootParamIds = [];
        foreach ($contract->parameters as $port => $semType) {
            $originId = 'param:' . $port;
            $rootParamIds[$port] = $originId;
            $netOrigins = $semType === 'network-context' ? [$originId] : [];
            $rootParamFacts[$port] = new LineageFact(
                type: $semType,
                originId: $originId,
                sourceOrigins: [],
                networkOrigins: $netOrigins,
                sensitivity: SecurityTier::PUBLIC_ONLY,
            );
        }

        /** @var array<string, array<string, LineageFact>> $produced */
        $produced = [];

        foreach ($nodes as $node) {
            $nodeKey = $node[0];
            if (isset($produced[$nodeKey])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-node-path');
            }
            $desc = $capabilities[$node[1]];

            $inFacts = [];
            $inIdx = 0;
            foreach ($desc->inputs as $port => $allowedTypes) {
                $fact = self::resolveFact($node[2][$inIdx], $rootInputFacts, $rootParamFacts, $produced, $projections);
                ++$inIdx;
                if (!isset($allowedTypes[$fact->type])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incompatible-semantic-type');
                }
                $acceptedTier = $desc->inputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
                if ($fact->sensitivity->exceeds($acceptedTier) || $fact->sensitivity->exceeds($desc->securityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                $inFacts[$port] = $fact;
            }

            $paramFacts = [];
            $paramIdx = 0;
            foreach ($desc->parameters as $port => $allowedTypes) {
                $fact = self::resolveFact($node[3][$paramIdx], $rootInputFacts, $rootParamFacts, $produced, $projections);
                ++$paramIdx;
                if (!isset($allowedTypes[$fact->type])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'parameter-role-mismatch');
                }
                if ($fact->sensitivity->exceeds(SecurityTier::PUBLIC_ONLY) || $fact->sensitivity->exceeds($desc->securityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                $paramFacts[$port] = $fact;
            }

            $netOrigins = CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts);
            if (count($netOrigins) > 1) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
            }

            $maxInTier = CoreGuards::maxFactSensitivity($inFacts, $paramFacts);
            if ($maxInTier->exceeds($desc->securityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
            }
            $mergedSources = CoreGuards::mergeSourceOrigins($inFacts, $paramFacts);

            if ($desc->lineageTransfer !== null) {
                $transferFn = $desc->lineageTransfer;
                $derivedFacts = $transferFn($nodeKey, $inFacts, $paramFacts, $policy);
                if (!is_array($derivedFacts)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-lineage-transfer');
                }
            } else {
                $derivedFacts = [];
                foreach ($desc->outputs as $outPort => $outType) {
                    $declaredOutTier = $desc->outputTiers[$outPort] ?? SecurityTier::PUBLIC_ONLY;
                    $effectiveTier = SecurityTier::max($maxInTier, $declaredOutTier);
                    $derivedFacts[$outPort] = new LineageFact(
                        type: $outType,
                        originId: 'out:' . $nodeKey . ':' . $outPort,
                        sourceOrigins: $mergedSources,
                        networkOrigins: $netOrigins,
                        sensitivity: $effectiveTier,
                    );
                }
            }

            // Enforce output port completeness, declared type, and non-downgrading sensitivity invariant.
            $finalNodeFacts = [];
            foreach ($desc->outputs as $outPort => $expectedOutType) {
                $fact = $derivedFacts[$outPort]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-lineage-output');
                if (!$fact instanceof LineageFact || $fact->type !== $expectedOutType) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'lineage-output-type-mismatch');
                }
                $declaredOutTier = $desc->outputTiers[$outPort] ?? SecurityTier::PUBLIC_ONLY;
                if ($maxInTier->exceeds($fact->sensitivity)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                if ($declaredOutTier->exceeds($fact->sensitivity)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                if ($fact->sensitivity->exceeds($maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
                $finalNodeFacts[$outPort] = $fact;
            }
            $produced[$nodeKey] = $finalNodeFacts;
        }

        // Verify contract exports (semantic type + SecurityTier + optional contract verifier).
        $exportFacts = [];
        foreach ($contract->outputs as $port => $expectedType) {
            if (!isset($exports[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-export');
            }
            $fact = self::resolveFact($exports[$port], $rootInputFacts, $rootParamFacts, $produced, $projections);
            if ($fact->type !== $expectedType) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incompatible-export-type');
            }
            $allowedExportTier = $contract->outputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
            if ($fact->sensitivity->exceeds($allowedExportTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
            }
            $exportFacts[$port] = $fact;
        }

        if ($contract->exportVerifier !== null) {
            $verifier = $contract->exportVerifier;
            $verifier($exportFacts, $rootInputIds, $rootParamIds, $policy);
        }
    }

    /**
     * @param string $origin Encoded origin tuple
     * @param array<string, LineageFact> $rootInputFacts
     * @param array<string, LineageFact> $rootParamFacts
     * @param array<string, array<string, LineageFact>> $produced
     * @param array<string, array<string, string>> $projections
     */
    private static function resolveFact(
        string $origin,
        array $rootInputFacts,
        array $rootParamFacts,
        array $produced,
        array $projections,
    ): LineageFact {
        if ($origin === '') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-origin-tag');
        }
        $tag = $origin[0];
        if ($tag === 'i') {
            $port = substr($origin, 1);

            return $rootInputFacts[$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input-port');
        }
        if ($tag === 'p') {
            $port = substr($origin, 1);

            return $rootParamFacts[$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-parameter-port');
        }
        if ($tag === 'o') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-node-output');
            }
            $key = substr($origin, 1, $last - 1);
            $port = substr($origin, $last + 1);

            return $produced[$key][$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-node-output');
        }
        if ($tag === 'f') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-field-projection');
            }
            $base = self::resolveFact(substr($origin, 1, $last - 1), $rootInputFacts, $rootParamFacts, $produced, $projections);
            $field = substr($origin, $last + 1);
            $targetType = $projections[$base->type][$field]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-field-projection');

            return new LineageFact(
                type: $targetType,
                originId: $base->originId . '.' . $field,
                sourceOrigins: $base->sourceOrigins,
                networkOrigins: $base->networkOrigins,
                sensitivity: $base->sensitivity,
                subjectType: $base->subjectType,
                terminalPolicy: $base->terminalPolicy,
                tags: $base->tags,
            );
        }

        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-origin-tag');
    }
}
