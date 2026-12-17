<?php
declare(strict_types=1);

namespace M05C3Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\ProbeFieldProjection;
use M05C2Lab\ProbeOriginBuild;
use M05C2Lab\ProbeOutputOrigin;
use M05C2Lab\ProbeRootInput;
use M05C2Lab\ProbeRootParameter;

// Bounded C3 semantic-compatibility laboratory module.
// Layers on top of C2 resolved plans (ProbeOriginBuild::WithNodeRecords)
// without modifying any C2 probe or claiming a frozen production API.

final class SemanticRejected extends \RuntimeException
{
    public function __construct(public readonly string $reason, ?string $message = null)
    {
        parent::__construct($message ?? $reason);
    }
}

final readonly class SemanticFact
{
    public function __construct(
        public string $type,
        public ProbeRootInput|ProbeRootParameter|ProbeOutputOrigin|ProbeFieldProjection $origin,
        public ?string $subjectType = null,
        public ProbeRootInput|ProbeRootParameter|ProbeOutputOrigin|ProbeFieldProjection|null $subjectOrigin = null,
        public ?ProbeRootInput $requestOrigin = null,
        public ?ProbeRootParameter $networkOrigin = null,
        public ?ProbeOutputOrigin $checkedNodeOrigin = null,
        public ?string $terminalPolicy = null,
    ) {}
}

final readonly class SemanticReport
{
    /**
     * @param array<string, SemanticFact> $exports
     * @param list<string> $visitedNodeKeys
     * @param list<string> $verifiedSubcompositions
     */
    public function __construct(
        public string $checker,
        public string $contract,
        public array $exports,
        public array $visitedNodeKeys,
        public array $verifiedSubcompositions = [],
    ) {}
}

/**
 * Validates that an occurrence path is a non-empty list of non-empty NUL-free strings
 * and returns a collision-free NUL-delimited lookup key.
 */
function originKey(mixed $path): string
{
    if (!is_array($path) || $path === [] || !array_is_list($path)) {
        throw new SemanticRejected('invalid-node-path', 'Node occurrence path must be a non-empty list');
    }
    foreach ($path as $segment) {
        if (!is_string($segment) || $segment === '' || str_contains($segment, "\0")) {
            throw new SemanticRejected('invalid-node-path', 'Node occurrence path segment must be a non-empty string without NUL bytes');
        }
    }
    return implode("\0", $path);
}

/**
 * Owned bounded catalogue of semantic root/subcomposition signatures, projected field roles,
 * and capability semantic contracts (non-author-writable, cached across calls).
 *
 * @return array{
 *     contracts: array<string, array<string, mixed>>,
 *     projections: array<string, array<string, string>>,
 *     capabilities: array<string, array<string, mixed>>
 * }
 */
function semanticCatalogue(): array
{
    static $catalogue = null;
    if ($catalogue !== null) {
        return $catalogue;
    }

    return $catalogue = [
        'contracts' => [
            'hash160' => [
                'inputs' => ['bytes' => 'bytes'],
                'parameters' => [],
                'outputs' => ['digest' => 'hash160-digest'],
                'allowZeroStepExport' => false,
            ],
            'public-address' => [
                'inputs' => ['request' => 'admitted-public-request'],
                'parameters' => ['network' => 'network-context'],
                'outputs' => ['result' => 'public-address-result'],
                'allowZeroStepExport' => false,
            ],
            'key-hash-address' => [
                'inputs' => ['keyHash' => 'hash160-digest'],
                'inputSubjects' => ['keyHash' => 'derived-compressed-public-key'],
                'parameters' => ['network' => 'network-context'],
                'outputs' => ['address' => 'address-text'],
                'allowZeroStepExport' => false,
            ],
            'make-result' => [
                'inputs' => ['address' => 'fixture-address'],
                'parameters' => [],
                'outputs' => ['result' => 'fixture-result'],
                'allowZeroStepExport' => false,
            ],
            'two-results' => [
                'inputs' => ['address' => 'fixture-address'],
                'parameters' => [],
                'outputs' => ['first' => 'fixture-result', 'second' => 'fixture-result'],
                'allowZeroStepExport' => false,
            ],
        ],
        // Advertised immutable field projections: [sourceSemanticType][fieldName] => targetSemanticType.
        'projections' => [
            'admitted-public-request' => [
                'relativePath' => 'admitted-relative-path',
            ],
            'admitted-public-node' => [
                'publicKey' => 'imported-compressed-public-key',
            ],
            'derived-public-node' => [
                'publicKey' => 'derived-compressed-public-key',
            ],
            'network-context' => [
                'p2pkhVersion' => 'p2pkh-version',
                'p2shVersion' => 'p2sh-version',
                'segwitHrp' => 'segwit-hrp',
            ],
            // Narrow role-specific parameter bundles (Area 2 comparison).
            'p2pkh-network-bundle' => [
                'p2pkhVersion' => 'p2pkh-version',
            ],
            'p2sh-network-bundle' => [
                'p2shVersion' => 'p2sh-version',
            ],
            'segwit-network-bundle' => [
                'segwitHrp' => 'segwit-hrp',
            ],
        ],
        'capabilities' => [
            'sha256' => [
                'inputs' => ['bytes' => ['bytes' => true, 'derived-compressed-public-key' => true, 'imported-compressed-public-key' => true, 'witness-v0-keyhash-script' => true, 'sha256-digest' => true, 'ripemd160-digest' => true, 'hash160-digest' => true]],
                'parameters' => [],
                'outputs' => ['digest' => 'sha256-digest'],
            ],
            'ripemd160' => [
                'inputs' => ['bytes' => ['bytes' => true, 'derived-compressed-public-key' => true, 'imported-compressed-public-key' => true, 'witness-v0-keyhash-script' => true, 'sha256-digest' => true, 'ripemd160-digest' => true, 'hash160-digest' => true]],
                'parameters' => [],
                'outputs' => ['digest' => 'ripemd160-digest'],
            ],
            'extended-public-key-admission' => [
                'inputs' => ['request' => ['admitted-public-request' => true]],
                'parameters' => [],
                'outputs' => ['node' => 'admitted-public-node'],
            ],
            'remaining-depth' => [
                'inputs' => ['node' => ['admitted-public-node' => true], 'request' => ['admitted-public-request' => true]],
                'parameters' => [],
                'outputs' => ['path' => 'depth-checked-path'],
            ],
            'ckd-public-path' => [
                'inputs' => ['parent' => ['admitted-public-node' => true], 'path' => ['depth-checked-path' => true]],
                'parameters' => [],
                'outputs' => ['node' => 'derived-public-node'],
            ],
            'p2pkh-payload' => [
                'inputs' => ['keyHash' => ['hash160-digest' => true]],
                'parameters' => ['version' => ['p2pkh-version' => true]],
                'outputs' => ['payload' => 'p2pkh-payload'],
            ],
            'witness-v0-keyhash-script' => [
                'inputs' => ['keyHash' => ['hash160-digest' => true]],
                'parameters' => [],
                'outputs' => ['script' => 'witness-v0-keyhash-script'],
            ],
            'p2sh-payload' => [
                'inputs' => ['scriptHash' => ['hash160-digest' => true]],
                'parameters' => ['version' => ['p2sh-version' => true]],
                'outputs' => ['payload' => 'p2sh-payload'],
            ],
            'base58check-encode' => [
                'inputs' => ['payload' => ['p2pkh-payload' => true, 'p2sh-payload' => true]],
                'parameters' => [],
                'outputs' => ['address' => 'address-text'],
            ],
            'segwit-v0-keyhash-encode' => [
                'inputs' => ['program' => ['hash160-digest' => true]],
                'parameters' => ['hrp' => ['segwit-hrp' => true]],
                'outputs' => ['address' => 'address-text'],
            ],
            'public-address-result' => [
                'inputs' => ['request' => ['admitted-public-request' => true], 'address' => ['address-text' => true]],
                'parameters' => [],
                'outputs' => ['result' => 'public-address-result'],
            ],
            'make-result' => [
                'inputs' => ['address' => ['fixture-address' => true]],
                'parameters' => [],
                'outputs' => ['result' => 'fixture-result'],
            ],
            'second-result-fixture' => [
                'inputs' => ['address' => ['fixture-address' => true]],
                'parameters' => [],
                'outputs' => ['result' => 'fixture-result'],
            ],
        ],
    ];
}

/**
 * Negative control: coarse structural / byte-width typing only.
 * Models what happens when a checker relies on width tags (bytes, digest20, digest32, byte1, node)
 * instead of semantic roles and producer lineage.
 */
final class CoarseWidthChecker
{
    /** @var array<string, array<string, array<string, string>>> */
    private const CAPABILITIES = [
        'sha256' => ['inputs' => ['bytes' => 'binary'], 'parameters' => [], 'outputs' => ['digest' => 'digest32']],
        'ripemd160' => ['inputs' => ['bytes' => 'binary'], 'parameters' => [], 'outputs' => ['digest' => 'digest20']],
        'extended-public-key-admission' => ['inputs' => ['request' => 'request'], 'parameters' => [], 'outputs' => ['node' => 'node']],
        'remaining-depth' => ['inputs' => ['node' => 'node', 'request' => 'request'], 'parameters' => [], 'outputs' => ['path' => 'path']],
        'ckd-public-path' => ['inputs' => ['parent' => 'node', 'path' => 'path'], 'parameters' => [], 'outputs' => ['node' => 'node']],
        'p2pkh-payload' => ['inputs' => ['keyHash' => 'digest20'], 'parameters' => ['version' => 'byte1'], 'outputs' => ['payload' => 'payload21']],
        'witness-v0-keyhash-script' => ['inputs' => ['keyHash' => 'digest20'], 'parameters' => [], 'outputs' => ['script' => 'script22']],
        'p2sh-payload' => ['inputs' => ['scriptHash' => 'digest20'], 'parameters' => ['version' => 'byte1'], 'outputs' => ['payload' => 'payload21']],
        'base58check-encode' => ['inputs' => ['payload' => 'payload21'], 'parameters' => [], 'outputs' => ['address' => 'string']],
        'segwit-v0-keyhash-encode' => ['inputs' => ['program' => 'digest20'], 'parameters' => ['hrp' => 'string'], 'outputs' => ['address' => 'string']],
        'public-address-result' => ['inputs' => ['request' => 'request', 'address' => 'string'], 'parameters' => [], 'outputs' => ['result' => 'result']],
        'make-result' => ['inputs' => ['address' => 'string'], 'parameters' => [], 'outputs' => ['result' => 'result']],
        'second-result-fixture' => ['inputs' => ['address' => 'string'], 'parameters' => [], 'outputs' => ['result' => 'result']],
    ];

    /** @var array<string, array<string, array<string, string>>> */
    private const CONTRACTS = [
        'hash160' => ['inputs' => ['bytes' => 'binary'], 'parameters' => [], 'outputs' => ['digest' => 'digest20']],
        'public-address' => ['inputs' => ['request' => 'request'], 'parameters' => ['network' => 'network'], 'outputs' => ['result' => 'result']],
        'two-results' => ['inputs' => ['address' => 'string'], 'parameters' => [], 'outputs' => ['first' => 'result', 'second' => 'result']],
    ];

    /** @var array<string, array<string, string>> */
    private const PROJECTIONS = [
        'node' => ['publicKey' => 'binary'],
        'network' => ['p2pkhVersion' => 'byte1', 'p2shVersion' => 'byte1', 'segwitHrp' => 'string'],
    ];

    public static function verify(array $plan, string $contract): bool
    {
        $spec = self::CONTRACTS[$contract] ?? throw new SemanticRejected('unknown-semantic-contract');
        $produced = [];
        $resolve = static function (mixed $source) use ($spec, &$produced): string {
            if ($source instanceof ProbeRootInput) {
                return $spec['inputs'][$source->port] ?? throw new SemanticRejected('unknown-root-input');
            }
            if ($source instanceof ProbeRootParameter) {
                return $spec['parameters'][$source->port] ?? throw new SemanticRejected('unknown-root-parameter');
            }
            if ($source instanceof ProbeOutputOrigin) {
                return $produced[originKey($source->path)][$source->port] ?? throw new SemanticRejected('unknown-output-origin');
            }
            if ($source instanceof ProbeFieldProjection) {
                if ($source->from instanceof ProbeFieldProjection) {
                    throw new SemanticRejected('nested-projection');
                }
                $base = match (true) {
                    $source->from instanceof ProbeRootInput => $spec['inputs'][$source->from->port] ?? null,
                    $source->from instanceof ProbeRootParameter => $spec['parameters'][$source->from->port] ?? null,
                    $source->from instanceof ProbeOutputOrigin => $produced[originKey($source->from->path)][$source->from->port] ?? null,
                    default => null,
                };
                if ($base === null || !isset(self::PROJECTIONS[$base][$source->field])) {
                    throw new SemanticRejected('invalid-field-projection');
                }
                return self::PROJECTIONS[$base][$source->field];
            }
            throw new SemanticRejected('unsupported-source-record');
        };
        $compatible = static fn (string $actual, string $expected): bool =>
            $actual === $expected || ($expected === 'binary' && in_array($actual, ['binary', 'digest20', 'digest32', 'script22', 'payload21'], true));

        foreach ($plan['nodes'] as $node) {
            if (!$node instanceof ProbeCapabilityNode) {
                throw new SemanticRejected('capability-node-record-required');
            }
            $cap = self::CAPABILITIES[$node->capability] ?? throw new SemanticRejected('unknown-capability-semantics');
            foreach ($cap['inputs'] as $port => $expected) {
                if (!$compatible($resolve($node->inputs[$port]), $expected)) {
                    throw new SemanticRejected('width-mismatch');
                }
            }
            foreach ($cap['parameters'] as $port => $expected) {
                if (!$compatible($resolve($node->parameters[$port]), $expected)) {
                    throw new SemanticRejected('width-mismatch');
                }
            }
            $produced[originKey($node->at)] = $cap['outputs'];
        }
        foreach ($spec['outputs'] as $port => $expected) {
            if (!$compatible($resolve($plan['outputs'][$port]), $expected)) {
                throw new SemanticRejected('export-width-mismatch');
            }
        }
        return true;
    }
}

/**
 * Candidate A: Fine-grained nominal semantic value types + field roles ONLY,
 * without producer-origin subject lineage or cross-step co-reference rules.
 * Demonstrates exactly which faults nominal types catch (p2pkhVersion vs p2shVersion)
 * and where they structurally fail on reusable capabilities like generic sha256/ripemd160/hash160.
 */
final class NominalTypeChecker
{
    public static function verify(array $plan, string $contract, ?array $catalogueOverride = null): bool
    {
        $catalogue = $catalogueOverride ?? semanticCatalogue();
        $spec = $catalogue['contracts'][$contract] ?? throw new SemanticRejected('unknown-semantic-contract');
        $produced = [];

        $resolve = static function (mixed $source) use ($spec, $catalogue, &$produced): string {
            if ($source instanceof ProbeRootInput) {
                return $spec['inputs'][$source->port] ?? throw new SemanticRejected('unknown-root-input');
            }
            if ($source instanceof ProbeRootParameter) {
                return $spec['parameters'][$source->port] ?? throw new SemanticRejected('unknown-root-parameter');
            }
            if ($source instanceof ProbeOutputOrigin) {
                return $produced[originKey($source->path)][$source->port] ?? throw new SemanticRejected('unknown-output-origin');
            }
            if ($source instanceof ProbeFieldProjection) {
                if ($source->from instanceof ProbeFieldProjection) {
                    throw new SemanticRejected('nested-projection');
                }
                $base = match (true) {
                    $source->from instanceof ProbeRootInput => $spec['inputs'][$source->from->port] ?? null,
                    $source->from instanceof ProbeRootParameter => $spec['parameters'][$source->from->port] ?? null,
                    $source->from instanceof ProbeOutputOrigin => $produced[originKey($source->from->path)][$source->from->port] ?? null,
                    default => null,
                };
                if ($base === null || !isset($catalogue['projections'][$base][$source->field])) {
                    throw new SemanticRejected('invalid-field-projection');
                }
                return $catalogue['projections'][$base][$source->field];
            }
            throw new SemanticRejected('unsupported-source-record');
        };

        foreach ($plan['nodes'] as $node) {
            if (!$node instanceof ProbeCapabilityNode) {
                throw new SemanticRejected('capability-node-record-required');
            }
            $cap = $catalogue['capabilities'][$node->capability] ?? throw new SemanticRejected('unknown-capability-semantics');
            foreach ($cap['inputs'] as $port => $allowedMap) {
                $actual = $resolve($node->inputs[$port]);
                // Without origin lineage, ripemd160 only advertises nominal 'ripemd160-digest',
                // so a pure nominal checker must either accept 'ripemd160-digest' wherever 20-byte
                // hash160 is expected OR duplicate ripemd160 per subject.
                $ok = isset($allowedMap[$actual]) || (isset($allowedMap['hash160-digest']) && $actual === 'ripemd160-digest');
                if (!$ok) {
                    throw new SemanticRejected('nominal-type-mismatch', "Port '$port' on '{$node->capability}' got '$actual'");
                }
            }
            foreach ($cap['parameters'] as $port => $allowedMap) {
                $actual = $resolve($node->parameters[$port]);
                if (!isset($allowedMap[$actual])) {
                    throw new SemanticRejected('parameter-role-mismatch', "Parameter '$port' on '{$node->capability}' got '$actual'");
                }
            }
            $produced[originKey($node->at)] = $cap['outputs'];
        }
        foreach ($spec['outputs'] as $port => $expected) {
            $actual = $resolve($plan['outputs'][$port]);
            $ok = $actual === $expected || ($expected === 'hash160-digest' && $actual === 'ripemd160-digest');
            if (!$ok) {
                throw new SemanticRejected('nominal-export-mismatch', "Export '$port' got '$actual', expected '$expected'");
            }
        }
        return true;
    }
}

/**
 * Candidate B (proposed): Bounded semantic value types + field roles +
 * deterministic O(N) forward producer-origin lineage + co-reference + exact port coverage
 * + unique validated occurrence paths + dead-node reachability + reached subcomposition
 * contract verification.
 * No unification, no backtracking, no arbitrary rewriting, no hardcoded step names,
 * and no per-node closure allocations on the setup hot path.
 */
final class BoundedLineageChecker
{
    /** @var array<string, true> */
    private const NETWORK_PARAMETER_TYPES = [
        'network-context' => true,
        'p2pkh-network-bundle' => true,
        'p2sh-network-bundle' => true,
        'segwit-network-bundle' => true,
    ];

    /**
     * Verifies BOTH the flattened root plan AND every reached subcomposition's own declared
     * contract & export obligations in the indexed C2 catalogue (closes F1 where C2 flattening
     * hides a broken intermediate subcomposition contract such as outer(SHA256) -> inner(RIPEMD160-only labeled hash160)).
     *
     * @param array<string, array<string, mixed>> $indexedFlows Normalized C2 flows keyed by composition ID
     * @param list<array{at: list<string>, composition: string}> $targets Occurrence choices for $root
    /**
     * Resolves and verifies a root flow AND every reached nested subcomposition's own declared
     * contract from the same indexed C2 catalogue. Owns its resolution and verification cache
     * privately so neither a pre-resolved plan nor a cross-catalogue cache can bypass verification.
     */
    public static function verifyCatalogueFlow(
        array $indexedFlows,
        string $root,
        array $targets,
        string $network,
        ?string $expectedPolicy = null,
        ?array $catalogueOverride = null,
        ?string $networkParameterType = null,
        ?array $c2ContractsOverride = null,
    ): SemanticReport {
        $verifiedCache = [];
        return self::verifyCatalogueFlowOwned(
            $indexedFlows,
            $root,
            $targets,
            $network,
            $expectedPolicy,
            $catalogueOverride,
            $networkParameterType,
            $c2ContractsOverride,
            $verifiedCache
        )['report'];
    }

    /**
     * Resolves and verifies a complete route set against one single indexed catalogue,
     * keeping subcomposition memoization privately scoped to that catalogue.
     *
     * @param array<string, array{0: string, 1: list<array{at: list<string>, composition: string}>, 2: string, 3: ?string}> $routes
     * @return array<string, array{plan: array<string, mixed>, report: SemanticReport}>
     */
    public static function verifyCatalogueRoutes(
        array $indexedFlows,
        array $routes,
        ?array $catalogueOverride = null,
        ?string $networkParameterType = null,
        ?array $c2ContractsOverride = null,
    ): array {
        $verifiedCache = [];
        $results = [];
        foreach ($routes as $key => [$root, $targets, $network, $expectedPolicy]) {
            $results[$key] = self::verifyCatalogueFlowOwned(
                $indexedFlows,
                $root,
                $targets,
                $network,
                $expectedPolicy,
                $catalogueOverride,
                $networkParameterType,
                $c2ContractsOverride,
                $verifiedCache
            );
        }
        return $results;
    }

    /**
     * @param array<string, true> $verifiedCache Private cache scoped strictly to one $indexedFlows instance
     * @return array{plan: array<string, mixed>, report: SemanticReport}
     */
    private static function verifyCatalogueFlowOwned(
        array $indexedFlows,
        string $root,
        array $targets,
        string $network,
        ?string $expectedPolicy,
        ?array $catalogueOverride,
        ?string $networkParameterType,
        ?array $c2ContractsOverride,
        array &$verifiedCache,
    ): array {
        if (!isset($indexedFlows[$root])) {
            throw new SemanticRejected('unknown-root-composition', "Unknown root composition '$root'");
        }
        $rootContract = $indexedFlows[$root]['contract'];
        $resolvedPlan = \M05C2Lab\resolvePlan(
            $indexedFlows,
            $root,
            $targets,
            $network,
            $c2ContractsOverride,
            'c3-catalogue-flow',
            ProbeOriginBuild::WithNodeRecords
        );

        // 1. Verify every reached subcomposition's own declared contract against its local body.
        $bindingsByPath = [];
        foreach ($targets as $entry) {
            $bindingsByPath[originKey($entry['at'])] = $entry['composition'];
        }
        $verifiedSubs = [];
        self::verifyReachedSubcompositions(
            $indexedFlows,
            $root,
            [],
            $targets,
            $bindingsByPath,
            $network,
            $expectedPolicy,
            $catalogueOverride,
            $networkParameterType,
            $c2ContractsOverride,
            $verifiedCache,
            $verifiedSubs
        );

        // 2. Verify the flattened root plan end-to-end.
        $report = self::verify(
            $resolvedPlan,
            $rootContract,
            $expectedPolicy,
            $catalogueOverride,
            $networkParameterType
        );

        return [
            'plan' => $resolvedPlan,
            'report' => new SemanticReport(
                $report->checker,
                $report->contract,
                $report->exports,
                $report->visitedNodeKeys,
                $verifiedSubs,
            ),
        ];
    }

    /**
     * Walks reached nested compositions/intents and verifies each reached subcomposition
     * against its own declared contract (memoized per unique (subId, relativeTargets, policy)).
     *
     * @param array<string, array<string, mixed>> $indexedFlows
     * @param list<string> $at
     * @param list<array{at: list<string>, composition: string}> $allTargets
     * @param array<string, string> $bindingsByPath
     * @param array<string, true> $verifiedCache
     * @param list<string> $verifiedSubs
     */
    private static function verifyReachedSubcompositions(
        array $indexedFlows,
        string $currentId,
        array $at,
        array $allTargets,
        array $bindingsByPath,
        string $network,
        ?string $expectedPolicy,
        ?array $catalogueOverride,
        ?string $networkParameterType,
        ?array $c2ContractsOverride,
        array &$verifiedCache,
        array &$verifiedSubs,
    ): void {
        $flow = $indexedFlows[$currentId];
        foreach ($flow['steps'] as $step) {
            $kind = $step['kind'];
            if ($kind === 'capability') {
                continue;
            }
            $childAt = [...$at, $step['id']];
            $childId = $kind === 'intent'
                ? ($bindingsByPath[originKey($childAt)] ?? throw new SemanticRejected('missing-occurrence-binding'))
                : $step['target'];

            $subTargets = self::extractSubTargets($allTargets, $childAt);
            $childContract = $indexedFlows[$childId]['contract'];
            $subPolicy = $childContract === 'key-hash-address' ? $expectedPolicy : null;
            $cacheKey = $childId . "\0" . ($subPolicy ?? '') . "\0" . ($networkParameterType ?? '') . "\0" . self::targetsCacheKey($subTargets);

            if (!isset($verifiedCache[$cacheKey])) {
                $subPlan = \M05C2Lab\resolvePlan(
                    $indexedFlows,
                    $childId,
                    $subTargets,
                    $network,
                    $c2ContractsOverride,
                    'c3-subcomposition',
                    ProbeOriginBuild::WithNodeRecords
                );
                self::verify($subPlan, $childContract, $subPolicy, $catalogueOverride, $networkParameterType);
                $verifiedCache[$cacheKey] = true;
            }
            $verifiedSubs[] = $childId . ':' . $childContract;

            self::verifyReachedSubcompositions(
                $indexedFlows,
                $childId,
                $childAt,
                $allTargets,
                $bindingsByPath,
                $network,
                $expectedPolicy,
                $catalogueOverride,
                $networkParameterType,
                $c2ContractsOverride,
                $verifiedCache,
                $verifiedSubs
            );
        }
    }

    /**
     * @param list<array{at: list<string>, composition: string}> $allTargets
     * @param list<string> $prefix
     * @return list<array{at: list<string>, composition: string}>
     */
    private static function extractSubTargets(array $allTargets, array $prefix): array
    {
        $prefixLen = count($prefix);
        $sub = [];
        foreach ($allTargets as $entry) {
            $path = $entry['at'];
            if (count($path) <= $prefixLen) {
                continue;
            }
            $matches = true;
            for ($i = 0; $i < $prefixLen; ++$i) {
                if ($path[$i] !== $prefix[$i]) {
                    $matches = false;
                    break;
                }
            }
            if ($matches) {
                $sub[] = ['at' => array_slice($path, $prefixLen), 'composition' => $entry['composition']];
            }
        }
        return $sub;
    }

    /** @param list<array{at: list<string>, composition: string}> $targets */
    private static function targetsCacheKey(array $targets): string
    {
        if ($targets === []) {
            return '';
        }
        $parts = [];
        foreach ($targets as $entry) {
            $parts[] = implode('/', $entry['at']) . '=' . $entry['composition'];
        }
        sort($parts, SORT_STRING);
        return implode(';', $parts);
    }

    public static function verify(
        array $plan,
        string $contract,
        ?string $expectedPolicy = null,
        ?array $catalogueOverride = null,
        ?string $networkParameterType = null,
    ): SemanticReport {
        $catalogue = $catalogueOverride ?? semanticCatalogue();
        $spec = $catalogue['contracts'][$contract] ?? throw new SemanticRejected('unknown-semantic-contract');

        // F5: Fail closed on public-address if caller omits expectedPolicy.
        if ($contract === 'public-address' && $expectedPolicy === null) {
            throw new SemanticRejected(
                'missing-expected-policy',
                "Contract 'public-address' requires an explicit non-null expectedPolicy"
            );
        }

        if ($plan['nodes'] === [] && !($spec['allowZeroStepExport'] ?? false)) {
            throw new SemanticRejected('zero-step-not-permitted', "Contract '$contract' does not permit zero-step export");
        }

        /** @var array<string, array<string, SemanticFact>> $produced */
        $produced = [];
        /** @var array<string, list<string>> $nodeDeps */
        $nodeDeps = [];
        /** @var list<array{0: string, 1: string}> $nodeMeta */
        $nodeMeta = [];
        /** @var array<string, ProbeRootInput> $rootInputs */
        $rootInputs = [];
        /** @var array<string, ProbeRootParameter> $rootParams */
        $rootParams = [];

        $projections = $catalogue['projections'];
        $capabilities = $catalogue['capabilities'];

        foreach ($plan['nodes'] as $node) {
            if (!$node instanceof ProbeCapabilityNode) {
                throw new SemanticRejected('capability-node-record-required');
            }
            // F2: Validate occurrence path segments (non-empty, NUL-free) and reject duplicates.
            $nodeKey = originKey($node->at);
            if (isset($produced[$nodeKey])) {
                throw new SemanticRejected('duplicate-node-path', "Duplicate node occurrence path for capability '{$node->capability}'");
            }
            $nodeMeta[] = [$nodeKey, $node->capability];
            $capSpec = $capabilities[$node->capability]
                ?? throw new SemanticRejected('unknown-capability-semantics', "Unknown capability '{$node->capability}'");

            $inFacts = [];
            $deps = [];
            $expectedInputs = $capSpec['inputs'];
            foreach ($expectedInputs as $port => $allowedMap) {
                if (!array_key_exists($port, $node->inputs)) {
                    throw new SemanticRejected('missing-input-port', "Missing input '$port' on '{$node->capability}'");
                }
                $src = $node->inputs[$port];
                $fact = self::resolveSource($src, $spec, $projections, $produced, $rootInputs, $rootParams, $networkParameterType);
                if (!isset($allowedMap[$fact->type])) {
                    $reason = match ($node->capability . ':' . $port) {
                        'p2pkh-payload:keyHash', 'witness-v0-keyhash-script:keyHash' => 'invalid-key-hash-lineage',
                        'p2sh-payload:scriptHash' => 'invalid-script-hash-lineage',
                        'segwit-v0-keyhash-encode:program' => 'invalid-witness-program-lineage',
                        default => 'incompatible-semantic-type',
                    };
                    throw new SemanticRejected(
                        $reason,
                        "Capability '{$node->capability}' input '$port' received semantic type '{$fact->type}'"
                    );
                }
                $inFacts[$port] = $fact;
                $dep = self::sourceNodeKey($src);
                if ($dep !== null) {
                    $deps[] = $dep;
                }
            }
            if (count($node->inputs) !== count($expectedInputs)) {
                $extra = array_key_first(array_diff_key($node->inputs, $expectedInputs));
                throw new SemanticRejected(
                    'unknown-input-port',
                    "Undeclared input port '$extra' on capability '{$node->capability}'"
                );
            }

            $paramFacts = [];
            $expectedParams = $capSpec['parameters'];
            foreach ($expectedParams as $port => $allowedMap) {
                if (!array_key_exists($port, $node->parameters)) {
                    throw new SemanticRejected('missing-parameter-port', "Missing parameter '$port' on '{$node->capability}'");
                }
                $src = $node->parameters[$port];
                $fact = self::resolveSource($src, $spec, $projections, $produced, $rootInputs, $rootParams, $networkParameterType);
                if (!isset($allowedMap[$fact->type])) {
                    throw new SemanticRejected(
                        'parameter-role-mismatch',
                        "Capability '{$node->capability}' parameter '$port' received role '{$fact->type}'"
                    );
                }
                $paramFacts[$port] = $fact;
                $dep = self::sourceNodeKey($src);
                if ($dep !== null) {
                    $deps[] = $dep;
                }
            }
            if (count($node->parameters) !== count($expectedParams)) {
                $extra = array_key_first(array_diff_key($node->parameters, $expectedParams));
                throw new SemanticRejected(
                    'unknown-parameter-port',
                    "Undeclared parameter port '$extra' on capability '{$node->capability}'"
                );
            }

            $nodeDeps[$nodeKey] = $deps;
            $produced[$nodeKey] = self::deriveOutputs($node, $inFacts, $paramFacts, $capSpec);
        }

        // Verify declared root exports satisfy contract semantic & lineage rules (and exact port set).
        $exports = [];
        $queue = [];
        $expectedOutputs = $spec['outputs'];
        foreach ($expectedOutputs as $port => $expectedType) {
            if (!array_key_exists($port, $plan['outputs'])) {
                throw new SemanticRejected('missing-export-port', "Missing export '$port'");
            }
            $src = $plan['outputs'][$port];
            $exportFact = self::resolveSource($src, $spec, $projections, $produced, $rootInputs, $rootParams, $networkParameterType);
            self::verifyExport($contract, $port, $expectedType, $exportFact, $rootInputs, $rootParams, $expectedPolicy);
            $exports[$port] = $exportFact;
            $dep = self::sourceNodeKey($src);
            if ($dep !== null) {
                $queue[] = $dep;
            }
        }
        if (count($plan['outputs']) !== count($expectedOutputs)) {
            $extra = array_key_first(array_diff_key($plan['outputs'], $expectedOutputs));
            throw new SemanticRejected('unknown-export-port', "Undeclared export port '$extra' on contract '$contract'");
        }

        // Backward reachability: reject unused/dead capability nodes (e.g., extra branch or ignored work).
        $visited = [];
        while ($queue !== []) {
            $current = array_pop($queue);
            if (isset($visited[$current])) {
                continue;
            }
            $visited[$current] = true;
            foreach ($nodeDeps[$current] ?? [] as $dep) {
                if (!isset($visited[$dep])) {
                    $queue[] = $dep;
                }
            }
        }
        foreach ($nodeMeta as [$key, $capName]) {
            if (!isset($visited[$key])) {
                throw new SemanticRejected(
                    'unused-capability-node',
                    "Capability node '$capName' does not contribute to any declared export"
                );
            }
        }

        return new SemanticReport('bounded-lineage', $contract, $exports, array_keys($visited));
    }

    /**
     * @param array<string, mixed> $spec
     * @param array<string, array<string, string>> $projections
     * @param array<string, array<string, SemanticFact>> $produced
     * @param array<string, ProbeRootInput> $rootInputs
     * @param array<string, ProbeRootParameter> $rootParams
     */
    private static function resolveSource(
        mixed $source,
        array $spec,
        array $projections,
        array &$produced,
        array &$rootInputs,
        array &$rootParams,
        ?string $networkParameterType,
    ): SemanticFact {
        if ($source instanceof ProbeOutputOrigin) {
            return $produced[originKey($source->path)][$source->port]
                ?? throw new SemanticRejected('unknown-output-origin');
        }
        if ($source instanceof ProbeRootInput) {
            $type = $spec['inputs'][$source->port] ?? throw new SemanticRejected('unknown-root-input');
            $rootInputs[$source->port] ??= $source;
            return new SemanticFact(
                type: $type,
                origin: $source,
                subjectType: $spec['inputSubjects'][$source->port] ?? null,
                requestOrigin: $type === 'admitted-public-request' ? $source : null,
            );
        }
        if ($source instanceof ProbeRootParameter) {
            return self::resolveRootParameter($source, $spec, $rootParams, $networkParameterType);
        }
        if ($source instanceof ProbeFieldProjection) {
            if ($source->from instanceof ProbeFieldProjection) {
                throw new SemanticRejected('nested-projection', 'Nested field projection is forbidden');
            }
            $base = self::resolveBaseOrigin($source->from, $spec, $produced, $rootInputs, $rootParams, $networkParameterType);
            $projectedType = $projections[$base->type][$source->field] ?? null;
            if ($projectedType === null) {
                throw new SemanticRejected(
                    'invalid-field-projection',
                    "Field '{$source->field}' is not an advertised projection on semantic type '{$base->type}'"
                );
            }
            return new SemanticFact(
                type: $projectedType,
                origin: $source,
                subjectType: $base->type,
                subjectOrigin: $base->origin,
                requestOrigin: $base->requestOrigin,
                networkOrigin: $base->networkOrigin,
            );
        }
        throw new SemanticRejected('unsupported-source-record');
    }

    /**
     * @param array<string, mixed> $spec
     * @param array<string, array<string, SemanticFact>> $produced
     * @param array<string, ProbeRootInput> $rootInputs
     * @param array<string, ProbeRootParameter> $rootParams
     */
    private static function resolveBaseOrigin(
        mixed $from,
        array $spec,
        array &$produced,
        array &$rootInputs,
        array &$rootParams,
        ?string $networkParameterType,
    ): SemanticFact {
        if ($from instanceof ProbeOutputOrigin) {
            return $produced[originKey($from->path)][$from->port]
                ?? throw new SemanticRejected('unknown-output-origin');
        }
        if ($from instanceof ProbeRootParameter) {
            return self::resolveRootParameter($from, $spec, $rootParams, $networkParameterType);
        }
        if ($from instanceof ProbeRootInput) {
            $type = $spec['inputs'][$from->port] ?? throw new SemanticRejected('unknown-root-input');
            $rootInputs[$from->port] ??= $from;
            return new SemanticFact(
                type: $type,
                origin: $from,
                subjectType: $spec['inputSubjects'][$from->port] ?? null,
                requestOrigin: $type === 'admitted-public-request' ? $from : null,
            );
        }
        throw new SemanticRejected('unsupported-projection-source');
    }

    /**
     * F6: Require the contract to actually declare $param->port BEFORE applying any
     * $networkParameterType override, and only set networkOrigin for actual network types.
     *
     * @param array<string, mixed> $spec
     * @param array<string, ProbeRootParameter> $rootParams
     */
    private static function resolveRootParameter(
        ProbeRootParameter $param,
        array $spec,
        array &$rootParams,
        ?string $networkParameterType,
    ): SemanticFact {
        if (!array_key_exists($param->port, $spec['parameters'])) {
            throw new SemanticRejected('unknown-root-parameter', "Undeclared root parameter '{$param->port}'");
        }
        $declaredType = $spec['parameters'][$param->port];
        $type = ($networkParameterType !== null && $param->port === 'network' && $declaredType === 'network-context')
            ? $networkParameterType
            : $declaredType;
        $rootParams[$param->port] ??= $param;
        return new SemanticFact(
            type: $type,
            origin: $param,
            networkOrigin: isset(self::NETWORK_PARAMETER_TYPES[$type]) ? $param : null,
        );
    }

    private static function sourceNodeKey(mixed $source): ?string
    {
        if ($source instanceof ProbeOutputOrigin) {
            return originKey($source->path);
        }
        if ($source instanceof ProbeFieldProjection && $source->from instanceof ProbeOutputOrigin) {
            return originKey($source->from->path);
        }
        return null;
    }

    /**
     * @param array<string, SemanticFact> $in
     * @param array<string, SemanticFact> $param
     * @param array<string, mixed> $capSpec
     * @return array<string, SemanticFact>
     */
    private static function deriveOutputs(ProbeCapabilityNode $node, array $in, array $param, array $capSpec): array
    {
        $at = $node->at;

        switch ($node->capability) {
            case 'sha256':
                return [
                    'digest' => new SemanticFact(
                        type: 'sha256-digest',
                        origin: new ProbeOutputOrigin($at, 'digest'),
                        subjectType: $in['bytes']->type,
                        subjectOrigin: $in['bytes']->origin,
                        requestOrigin: $in['bytes']->requestOrigin,
                        networkOrigin: $in['bytes']->networkOrigin,
                    ),
                ];

            case 'ripemd160':
                $bytes = $in['bytes'];
                if ($bytes->type === 'sha256-digest') {
                    return [
                        'digest' => new SemanticFact(
                            type: 'hash160-digest',
                            origin: new ProbeOutputOrigin($at, 'digest'),
                            subjectType: $bytes->subjectType,
                            subjectOrigin: $bytes->subjectOrigin,
                            requestOrigin: $bytes->requestOrigin,
                            networkOrigin: $bytes->networkOrigin,
                        ),
                    ];
                }
                return [
                    'digest' => new SemanticFact(
                        type: 'ripemd160-digest',
                        origin: new ProbeOutputOrigin($at, 'digest'),
                        subjectType: $bytes->type,
                        subjectOrigin: $bytes->origin,
                        requestOrigin: $bytes->requestOrigin,
                        networkOrigin: $bytes->networkOrigin,
                    ),
                ];

            case 'extended-public-key-admission':
                return [
                    'node' => new SemanticFact(
                        type: 'admitted-public-node',
                        origin: new ProbeOutputOrigin($at, 'node'),
                        requestOrigin: $in['request']->requestOrigin,
                        networkOrigin: isset($param['network']) ? $param['network']->networkOrigin : null,
                    ),
                ];

            case 'remaining-depth':
                if ($in['node']->requestOrigin !== $in['request']->requestOrigin) {
                    throw new SemanticRejected('mismatched-request-context', 'remaining-depth node and request do not share request origin');
                }
                if (!$in['node']->origin instanceof ProbeOutputOrigin) {
                    throw new SemanticRejected('invalid-node-origin');
                }
                return [
                    'path' => new SemanticFact(
                        type: 'depth-checked-path',
                        origin: new ProbeOutputOrigin($at, 'path'),
                        requestOrigin: $in['request']->requestOrigin,
                        checkedNodeOrigin: $in['node']->origin,
                    ),
                ];

            case 'ckd-public-path':
                if ($in['path']->type === 'admitted-relative-path') {
                    // C4 (2C): remaining-depth guard is mandatory pre-loop inside ckd-public-path;
                    // verify parent and projected request.relativePath share the same request origin.
                    if ($in['parent']->requestOrigin === null || $in['parent']->requestOrigin !== $in['path']->requestOrigin) {
                        throw new SemanticRejected('mismatched-request-context', 'ckd-public-path parent and relativePath do not share request origin');
                    }
                } else {
                    $parentOrigin = $in['parent']->origin;
                    $checked = $in['path']->checkedNodeOrigin;
                    if (!$parentOrigin instanceof ProbeOutputOrigin
                        || $checked === null
                        || $checked->path !== $parentOrigin->path
                        || $checked->port !== $parentOrigin->port
                    ) {
                        throw new SemanticRejected('unmatched-depth-node', 'ckd-public-path parent does not match remaining-depth checked node');
                    }
                }
                return [
                    'node' => new SemanticFact(
                        type: 'derived-public-node',
                        origin: new ProbeOutputOrigin($at, 'node'),
                        requestOrigin: $in['parent']->requestOrigin,
                        networkOrigin: $in['parent']->networkOrigin,
                    ),
                ];

            case 'p2pkh-payload':
                if ($in['keyHash']->subjectType !== 'derived-compressed-public-key') {
                    throw new SemanticRejected(
                        'invalid-key-hash-lineage',
                        "p2pkh-payload requires HASH160 of derived-compressed-public-key, got subject '{$in['keyHash']->subjectType}'"
                    );
                }
                if ($in['keyHash']->networkOrigin !== null && $in['keyHash']->networkOrigin !== $param['version']->networkOrigin) {
                    throw new SemanticRejected('mismatched-network-context', 'p2pkh-payload keyHash network origin disagrees with version parameter network origin');
                }
                return [
                    'payload' => new SemanticFact(
                        type: 'p2pkh-payload',
                        origin: new ProbeOutputOrigin($at, 'payload'),
                        requestOrigin: $in['keyHash']->requestOrigin,
                        networkOrigin: $param['version']->networkOrigin,
                        terminalPolicy: 'p2pkh',
                    ),
                ];

            case 'witness-v0-keyhash-script':
                if ($in['keyHash']->subjectType !== 'derived-compressed-public-key') {
                    throw new SemanticRejected(
                        'invalid-key-hash-lineage',
                        "witness-v0-keyhash-script requires HASH160 of derived-compressed-public-key, got subject '{$in['keyHash']->subjectType}'"
                    );
                }
                return [
                    'script' => new SemanticFact(
                        type: 'witness-v0-keyhash-script',
                        origin: new ProbeOutputOrigin($at, 'script'),
                        subjectType: 'key-hash160-digest',
                        subjectOrigin: $in['keyHash']->origin,
                        requestOrigin: $in['keyHash']->requestOrigin,
                        networkOrigin: $in['keyHash']->networkOrigin,
                    ),
                ];

            case 'p2sh-payload':
                if ($in['scriptHash']->subjectType !== 'witness-v0-keyhash-script') {
                    throw new SemanticRejected(
                        'invalid-script-hash-lineage',
                        "p2sh-payload requires HASH160 of witness-v0-keyhash-script, got subject '{$in['scriptHash']->subjectType}'"
                    );
                }
                if ($in['scriptHash']->networkOrigin !== null && $in['scriptHash']->networkOrigin !== $param['version']->networkOrigin) {
                    throw new SemanticRejected('mismatched-network-context', 'p2sh-payload scriptHash network origin disagrees with version parameter network origin');
                }
                return [
                    'payload' => new SemanticFact(
                        type: 'p2sh-payload',
                        origin: new ProbeOutputOrigin($at, 'payload'),
                        requestOrigin: $in['scriptHash']->requestOrigin,
                        networkOrigin: $param['version']->networkOrigin,
                        terminalPolicy: 'p2sh-p2wpkh',
                    ),
                ];

            case 'base58check-encode':
                return [
                    'address' => new SemanticFact(
                        type: 'address-text',
                        origin: new ProbeOutputOrigin($at, 'address'),
                        requestOrigin: $in['payload']->requestOrigin,
                        networkOrigin: $in['payload']->networkOrigin,
                        terminalPolicy: $in['payload']->terminalPolicy,
                    ),
                ];

            case 'segwit-v0-keyhash-encode':
                if ($in['program']->subjectType !== 'derived-compressed-public-key') {
                    throw new SemanticRejected(
                        'invalid-witness-program-lineage',
                        "segwit-v0-keyhash-encode requires HASH160 of derived-compressed-public-key, got subject '{$in['program']->subjectType}'"
                    );
                }
                if ($in['program']->networkOrigin !== null && $in['program']->networkOrigin !== $param['hrp']->networkOrigin) {
                    throw new SemanticRejected('mismatched-network-context', 'segwit-v0-keyhash-encode program network origin disagrees with hrp parameter network origin');
                }
                return [
                    'address' => new SemanticFact(
                        type: 'address-text',
                        origin: new ProbeOutputOrigin($at, 'address'),
                        requestOrigin: $in['program']->requestOrigin,
                        networkOrigin: $param['hrp']->networkOrigin,
                        terminalPolicy: 'p2wpkh',
                    ),
                ];

            case 'public-address-result':
                if ($in['address']->requestOrigin === null || $in['address']->requestOrigin !== $in['request']->requestOrigin) {
                    throw new SemanticRejected('mismatched-request-context', 'public-address-result address does not originate from the same admitted request');
                }
                if ($in['address']->networkOrigin === null) {
                    throw new SemanticRejected('mismatched-network-context', 'public-address-result address lacks bound network context');
                }
                return [
                    'result' => new SemanticFact(
                        type: 'public-address-result',
                        origin: new ProbeOutputOrigin($at, 'result'),
                        requestOrigin: $in['request']->requestOrigin,
                        networkOrigin: $in['address']->networkOrigin,
                        terminalPolicy: $in['address']->terminalPolicy,
                    ),
                ];

            default:
                $facts = [];
                foreach ($capSpec['outputs'] as $port => $type) {
                    $facts[$port] = new SemanticFact($type, new ProbeOutputOrigin($at, $port));
                }
                return $facts;
        }
    }

    /**
     * @param array<string, ProbeRootInput> $rootInputs
     * @param array<string, ProbeRootParameter> $rootParams
     */
    private static function verifyExport(
        string $contract,
        string $port,
        string $expectedType,
        SemanticFact $fact,
        array $rootInputs,
        array $rootParams,
        ?string $expectedPolicy,
    ): void {
        if ($fact->type !== $expectedType) {
            $reason = $contract === 'hash160' ? 'invalid-hash160-lineage' : 'incompatible-export-type';
            throw new SemanticRejected($reason, "Export '$port' of '$contract' got '{$fact->type}', expected '$expectedType'");
        }
        if ($contract === 'hash160') {
            $rootBytes = $rootInputs['bytes'] ?? null;
            if ($rootBytes === null || $fact->subjectOrigin !== $rootBytes) {
                throw new SemanticRejected('invalid-hash160-lineage', 'hash160 export must be SHA256->RIPEMD160 of root input bytes');
            }
        }
        if ($contract === 'key-hash-address') {
            $rootNet = $rootParams['network'] ?? null;
            if ($rootNet === null || $fact->networkOrigin !== $rootNet) {
                throw new SemanticRejected('mismatched-network-context', 'key-hash-address export must match bound root network parameter');
            }
            if ($expectedPolicy !== null && $fact->terminalPolicy !== $expectedPolicy) {
                throw new SemanticRejected(
                    'policy-terminal-mismatch',
                    "Expected terminal policy '$expectedPolicy', got '{$fact->terminalPolicy}'"
                );
            }
        }
        if ($contract === 'public-address') {
            $rootReq = $rootInputs['request'] ?? null;
            $rootNet = $rootParams['network'] ?? null;
            if ($rootReq === null || $fact->requestOrigin !== $rootReq) {
                throw new SemanticRejected('mismatched-request-context', 'public-address export must match root request');
            }
            if ($rootNet === null || $fact->networkOrigin !== $rootNet) {
                throw new SemanticRejected('mismatched-network-context', 'public-address export must match bound root network parameter');
            }
            if ($expectedPolicy === null) {
                throw new SemanticRejected('missing-expected-policy', "Contract 'public-address' requires an explicit non-null expectedPolicy");
            }
            if ($fact->terminalPolicy !== $expectedPolicy) {
                throw new SemanticRejected(
                    'policy-terminal-mismatch',
                    "Expected terminal policy '$expectedPolicy', got '{$fact->terminalPolicy}'"
                );
            }
        }
    }
}

/**
 * Candidate C (steelmanned comparison): Closed exact-template matching on expanded capability paths,
 * capabilities, AND exact resolved input/parameter wiring.
 * Catches wiring/role mutations on fixed declarations, but rejects legitimate local step renames
 * or composition-wrapper refactorings and duplicates declarations into templates.
 */
final class ExactTemplateChecker
{
    public static function verifyAgainstReference(array $plan, array $referencePlan): bool
    {
        if (count($plan['nodes']) !== count($referencePlan['nodes'])) {
            throw new SemanticRejected('template-node-count-mismatch');
        }
        $normalize = static function (mixed $source): mixed {
            if ($source instanceof ProbeRootInput) {
                return ['root-input', $source->port];
            }
            if ($source instanceof ProbeRootParameter) {
                return ['root-param', $source->port];
            }
            if ($source instanceof ProbeOutputOrigin) {
                return ['output', $source->path, $source->port];
            }
            if ($source instanceof ProbeFieldProjection) {
                return ['field', $source->from instanceof ProbeRootInput
                    ? ['root-input', $source->from->port]
                    : ($source->from instanceof ProbeRootParameter
                        ? ['root-param', $source->from->port]
                        : ($source->from instanceof ProbeOutputOrigin
                            ? ['output', $source->from->path, $source->from->port]
                            : ['nested'])), $source->field];
            }
            return ['other'];
        };
        foreach ($plan['nodes'] as $i => $node) {
            $ref = $referencePlan['nodes'][$i];
            if ($node->at !== $ref->at || $node->capability !== $ref->capability) {
                throw new SemanticRejected('template-path-or-capability-mismatch');
            }
            if (array_map($normalize, $node->inputs) !== array_map($normalize, $ref->inputs)
                || array_map($normalize, $node->parameters) !== array_map($normalize, $ref->parameters)
            ) {
                throw new SemanticRejected('template-wiring-mismatch');
            }
        }
        if (array_map($normalize, $plan['outputs']) !== array_map($normalize, $referencePlan['outputs'])) {
            throw new SemanticRejected('template-export-mismatch');
        }
        return true;
    }
}
