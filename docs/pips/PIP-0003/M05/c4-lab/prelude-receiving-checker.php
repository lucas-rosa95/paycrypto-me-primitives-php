<?php
declare(strict_types=1);

namespace M05C4Entry;

use M05C2Lab\{ProbeCapabilityNode, ProbeFieldProjection, ProbeOriginBuild, ProbeOutputOrigin, ProbeRootInput, ProbeRootParameter};
use M05C3Lab\{BoundedLineageChecker, ImmutableNetworkDefinition as Network, SemanticFact, SemanticRejected};
use function M05C2Lab\{fixtureTargets, identifier, indexFlow, keyedTargetStep, mapFields, resolvePlan, selectedFlow, selectedLinks};
use function M05C3Lab\semanticCatalogue;

require_once __DIR__ . '/../c3-lab/semantic-checker.php';

// Offline M05/C4 unified assembly laboratory (agreed 1A / 2C / 3A / 4A / 5B + A1-A3).
// - C2 route catalogue stays rooted at (admitted-public-request, @network) with 3 step categories.
// - Agreed C4 public-address route uses 5 steps (46 expanded nodes across 6 routes):
//     admit(@network) -> derive(admit.node, $request.relativePath) -> keyhash -> encode -> result.
// - Entry/Assembly owns two inspectable structured descriptors verified in one unified setup pass:
//     1) derive-public-address: raw-public-request-admission -> explicit intent router (network, policy)
//        delivering bound ImmutableNetworkDefinition (@network) to each verified public-address route;
//     2) derive-receiving-address: raw-receiving-request-admission -> 4-step receiving workflow
//        (select -> request -> bound entry derive-public-address -> result).

const PRELUDE_CAPABILITIES = [
    'raw-public-request-admission' => [['request' => 'raw-public-request'], 'request', 'admitted-public-request'],
    'raw-receiving-request-admission' => [['request' => 'raw-receiving-request'], 'request', 'admitted-receiving-request'],
];

const RECEIVING_WORKFLOW_CAPABILITIES = [
    'account-key-selection' => [['request' => 'admitted-receiving-request'], 'key', 'selected-account-key'],
    'receiving-public-request' => [
        ['request' => 'admitted-receiving-request', 'key' => 'selected-account-key'], 'generic', 'raw-public-request',
    ],
    'receiving-address-result' => [
        ['request' => 'admitted-receiving-request', 'generic' => 'public-address-result'], 'result', 'receiving-address-result',
    ],
];

// Retained strictly for explicit 4B (3-step) comparison mode; disallowed in agreed 4A verification.
const MERGED_RECEIVING_CAPABILITY = [
    'select-and-prepare' => [['request' => 'admitted-receiving-request'], 'generic', 'raw-public-request'],
];

const REQUIRED_PUBLIC_ROUTES = [
    'mainnet/p2pkh' => ['mainnet', 'p2pkh'],
    'mainnet/p2sh-p2wpkh' => ['mainnet', 'p2sh-p2wpkh'],
    'mainnet/p2wpkh' => ['mainnet', 'p2wpkh'],
    'testnet/p2pkh' => ['testnet', 'p2pkh'],
    'testnet/p2sh-p2wpkh' => ['testnet', 'p2sh-p2wpkh'],
    'testnet/p2wpkh' => ['testnet', 'p2wpkh'],
];

/**
 * Agreed C4 semantic catalogue override for route verification (1A+A1 + 2C+A2):
 * - extended-public-key-admission requires @network ('network-context') so admit and encode
 *   share one verified networkOrigin end-to-end.
 * - ckd-public-path accepts projected $request.relativePath ('admitted-relative-path') directly
 *   (mandatory pre-HMAC remaining-depth guard lives inside ckd-public-path).
 */
function c4RouteCatalogue(bool $withSeparateDepth = false, bool $requireAdmitNetwork = true): array
{
    $catalogue = semanticCatalogue();
    if ($requireAdmitNetwork) {
        $catalogue['capabilities']['extended-public-key-admission']['parameters'] = [
            'network' => ['network-context' => true],
        ];
    }
    if (!$withSeparateDepth) {
        $catalogue['capabilities']['ckd-public-path']['inputs']['path'] = [
            'admitted-relative-path' => true,
        ];
    }
    return $catalogue;
}

/**
 * Builds the 5-step C4 public-address flow (2C: no pass-through remaining-depth step).
 * Note: frozen C2 probe-authoring.php restricts fixture field-name projection to
 * {publicKey, p2pkhVersion, p2shVersion, segwitHrp}, so the C2 structural pass wires
 * derive.path from input 'request' and applyC4Bindings() materializes the exact
 * ProbeFieldProjection($request, 'relativePath') + admit(@network) checked strictly by C3/C4.
 */
function c4PublicAddressSource(array $baseSource): array
{
    $out = [];
    foreach ($baseSource as $flow) {
        if ($flow['id'] !== 'public-address') {
            $out[] = $flow;
            continue;
        }
        $out[] = [
            'id' => 'public-address',
            'contract' => 'public-address',
            'steps' => [
                [
                    'id' => 'admit', 'capability' => 'extended-public-key-admission',
                    'inputs' => [['request' => ['input' => 'request']]],
                    'parameters' => [],
                ],
                [
                    'id' => 'derive', 'capability' => 'ckd-public-path',
                    'inputs' => [
                        ['parent' => ['step' => 'admit', 'output' => 'node']],
                        ['path' => ['input' => 'request']],
                    ],
                    'parameters' => [],
                ],
                [
                    'id' => 'keyhash', 'composition' => 'hash160',
                    'inputs' => [['bytes' => ['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']]],
                    'parameters' => [],
                ],
                [
                    'id' => 'encode', 'intent' => 'key-hash-address',
                    'inputs' => [['keyHash' => ['step' => 'keyhash', 'output' => 'digest']]],
                    'parameters' => [['network' => ['parameter' => 'network']]],
                ],
                [
                    'id' => 'result', 'capability' => 'public-address-result',
                    'inputs' => [
                        ['request' => ['input' => 'request']],
                        ['address' => ['step' => 'encode', 'output' => 'address']],
                    ],
                    'parameters' => [],
                ],
            ],
            'outputs' => [['result' => ['step' => 'result', 'output' => 'result']]],
        ];
    }
    return $out;
}

/**
 * Materializes the agreed C4 bindings on an already C2-resolved plan (without touching frozen C2 probe-authoring.php):
 * - A1: attaches the route's bound @network root parameter to extended-public-key-admission.
 * - A2 (2C): materializes single-level ProbeFieldProjection($request, 'relativePath') on ckd-public-path.path.
 */
function bindAdmitNetworkParameter(
    array $plan,
    ?ProbeRootParameter $overrideParam = null,
    bool $projectRelativePath = false,
    bool $bindAdmitNetwork = true,
): array {
    $rootNetwork = $overrideParam;
    if ($bindAdmitNetwork && $rootNetwork === null) {
        foreach ($plan['nodes'] as $node) {
            foreach ($node->parameters as $src) {
                if ($src instanceof ProbeRootParameter && $src->port === 'network') {
                    $rootNetwork = $src;
                    break 2;
                }
                if ($src instanceof ProbeFieldProjection && $src->from instanceof ProbeRootParameter && $src->from->port === 'network') {
                    $rootNetwork = $src->from;
                    break 2;
                }
            }
        }
    }
    if ($bindAdmitNetwork && $rootNetwork === null) {
        throw new SemanticRejected('missing-network-binding', 'Route plan lacks root network parameter');
    }
    $nodes = [];
    foreach ($plan['nodes'] as $node) {
        if ($bindAdmitNetwork && $node->capability === 'extended-public-key-admission') {
            $nodes[] = new ProbeCapabilityNode(
                $node->at,
                $node->capability,
                $node->inputs,
                ['network' => $rootNetwork] + $node->parameters,
            );
        } elseif ($projectRelativePath
            && $node->capability === 'ckd-public-path'
            && ($node->inputs['path'] ?? null) instanceof ProbeRootInput
        ) {
            $inputs = $node->inputs;
            $inputs['path'] = new ProbeFieldProjection($inputs['path'], 'relativePath');
            $nodes[] = new ProbeCapabilityNode(
                $node->at,
                $node->capability,
                $inputs,
                $node->parameters,
            );
        } else {
            $nodes[] = $node;
        }
    }
    return ['nodes' => $nodes, 'outputs' => $plan['outputs']];
}

function step(string $id, string $target, array $inputs, string $kind = 'capability'): array
{
    return ['id' => $id, $kind => $target, 'inputs' => $inputs, 'parameters' => []];
}

/**
 * 5B inspectable descriptor for the generic public-address entry:
 *   raw-public-request-admission -> explicit intent router (network, policy) -> bound public-address route + @network.
 *
 * @param array<string, Network> $networks
 */
function publicEntryDescriptor(array $networks): array
{
    $routes = [];
    foreach (REQUIRED_PUBLIC_ROUTES as $key => [$networkId, $policy]) {
        $routes[$key] = [
            'network' => $networkId,
            'policy' => $policy,
            'definition' => $networks[$networkId] ?? null,
            'route' => $key,
            'bindNetworkParameter' => true,
        ];
    }
    return [
        'id' => 'derive-public-address',
        'input' => 'raw-public-request',
        'output' => 'public-address-result',
        'prelude' => step('prelude', 'raw-public-request-admission', [['request' => ['input' => 'request']]]),
        'router' => [
            'input' => ['step' => 'prelude', 'output' => 'request'],
            'routes' => $routes,
        ],
    ];
}

/**
 * 5B inspectable descriptor for the receiving-address entry:
 *   raw-receiving-request-admission -> 4-step (4A) or 3-step (4B) workflow calling bound entry derive-public-address.
 */
function receivingEntryDescriptor(bool $fourStep = true): array
{
    $admitted = ['request' => ['step' => 'prelude', 'output' => 'request']];
    $steps = $fourStep ? [
        step('select', 'account-key-selection', [$admitted]),
        step('request', 'receiving-public-request', [$admitted, ['key' => ['step' => 'select', 'output' => 'key']]]),
    ] : [
        step('request', 'select-and-prepare', [$admitted]),
    ];
    // Explicitly targets the bound assembly entry ('entry'), never admitted route 'composition' public-address.
    $steps[] = [
        'id' => 'generic',
        'entry' => 'derive-public-address',
        'inputs' => [['request' => ['step' => 'request', 'output' => 'generic']]],
        'parameters' => [],
    ];
    $steps[] = step('result', 'receiving-address-result', [
        $admitted,
        ['generic' => ['step' => 'generic', 'output' => 'result']],
    ]);

    return [
        'id' => 'derive-receiving-address',
        'input' => 'raw-receiving-request',
        'output' => 'receiving-address-result',
        'prelude' => step('prelude', 'raw-receiving-request-admission', [['request' => ['input' => 'request']]]),
        'steps' => $steps,
        'outputs' => [['result' => ['step' => 'result', 'output' => 'result']]],
    ];
}

/**
 * @param list<array{at: list<string>, composition: string}> $allTargets
 * @param list<string> $prefix
 * @return list<array{at: list<string>, composition: string}>
 */
function extractRelativeSubTargets(array $allTargets, array $prefix): array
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
function subTargetsCacheKey(array $targets): string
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

/**
 * Verifies all 6 C2 route plans + reached subcompositions through BoundedLineageChecker
 * in a single pass per route (no weakened bridge catalogue):
 * - C3 historical 2A mode delegates directly to BoundedLineageChecker::verifyCatalogueRoutes().
 * - Agreed C4 2C+A1 mode resolves each route via C2 resolvePlan(), verifies every reached
 *   subcomposition (including depth >= 2 nested intents via relative sub-targets) via
 *   BoundedLineageChecker::verifyCatalogueFlow() with a privately scoped cache, materializes
 *   A1 (admit @network) and/or A2 ($request.relativePath), and verifies the final plan once
 *   against the strict C4 catalogue.
 *
 * @return array<string, array{plan: array<string, mixed>, report: \M05C3Lab\SemanticReport}>
 */
function verifyPublicRoutes(
    array $source,
    array $routes,
    bool $withSeparateDepth = false,
    bool $bindAdmitNetwork = true,
): array {
    $flows = [];
    foreach ($source as $i => $row) {
        indexFlow($flows, selectedFlow($row, $i));
    }
    if (count($routes) !== 6) {
        throw new SemanticRejected('route-coverage');
    }
    if ($withSeparateDepth && !$bindAdmitNetwork) {
        $specs = [];
        foreach ($routes as [$root, $targets, $network, $policy]) {
            $specs["$network/$policy"] = [$root, fixtureTargets(['targets' => $targets]), $network, $policy];
        }
        $checked = BoundedLineageChecker::verifyCatalogueRoutes($flows, $specs);
        if (count($checked) !== 6) {
            throw new SemanticRejected('route-coverage');
        }
        return $checked;
    }

    $strictC4Catalogue = c4RouteCatalogue($withSeparateDepth, requireAdmitNetwork: $bindAdmitNetwork);
    $verifiedSubs = [];
    $verified = [];
    foreach ($routes as [$root, $targets, $network, $policy]) {
        $key = "$network/$policy";
        $normalizedTargets = fixtureTargets(['targets' => $targets]);
        $resolvedPlan = resolvePlan(
            $flows,
            $root,
            $normalizedTargets,
            $network,
            null,
            'c4-catalogue-route',
            ProbeOriginBuild::WithNodeRecords,
        );

        // Verify every reached subcomposition's own declared contract against this same indexed catalogue,
        // preserving depth >= 2 relative intent targets and keying the memoization cache by sub-targets.
        $bindingsByStep = [];
        foreach ($normalizedTargets as $entry) {
            if (count($entry['at']) === 1) {
                $bindingsByStep[$entry['at'][0]] = $entry['composition'];
            }
        }
        foreach ($flows[$root]['steps'] as $step) {
            if ($step['kind'] === 'capability') {
                continue;
            }
            $childId = $step['kind'] === 'intent'
                ? ($bindingsByStep[$step['id']] ?? throw new SemanticRejected('missing-occurrence-binding'))
                : $step['target'];
            $childContract = $flows[$childId]['contract'];
            $childPolicy = $childContract === 'key-hash-address' ? $policy : null;
            $subTargets = extractRelativeSubTargets($normalizedTargets, [$step['id']]);
            $subKey = $childId . "\0" . ($childPolicy ?? '') . "\0" . subTargetsCacheKey($subTargets);
            if (!isset($verifiedSubs[$subKey])) {
                BoundedLineageChecker::verifyCatalogueFlow(
                    $flows,
                    $childId,
                    $subTargets,
                    $network,
                    $childPolicy,
                    $strictC4Catalogue,
                );
                $verifiedSubs[$subKey] = true;
            }
        }

        $finalPlan = ($bindAdmitNetwork || !$withSeparateDepth)
            ? bindAdmitNetworkParameter(
                $resolvedPlan,
                null,
                projectRelativePath: !$withSeparateDepth,
                bindAdmitNetwork: $bindAdmitNetwork,
            )
            : $resolvedPlan;
        $report = BoundedLineageChecker::verify($finalPlan, $flows[$root]['contract'], $policy, $strictC4Catalogue);
        if ($report->contract !== 'public-address') {
            throw new SemanticRejected('wrong-body');
        }
        $verified[$key] = ['plan' => $finalPlan, 'report' => $report];
    }
    if (count($verified) !== 6) {
        throw new SemanticRejected('route-coverage');
    }
    return $verified;
}

function resolveDescriptorBinding(
    array $binding,
    array $inputs,
    array $outputs,
    array &$unused,
): SemanticFact {
    $source = $binding['source'];
    if ($source[0] === 'input') {
        return $inputs[$source[1]] ?? throw new SemanticRejected('unknown-input');
    }
    if ($source[0] === 'output') {
        unset($unused[$source[1]]);
        return $outputs[$source[1]][$source[2]] ?? throw new SemanticRejected('unknown-output');
    }
    throw new SemanticRejected('unsupported-source');
}

function parseEntryStep(array $row, string $owner, int $index): array
{
    if (isset($row['entry'])) {
        mapFields($row, ['id', 'entry', 'inputs', 'parameters'], [], $owner, $index);
        $id = identifier($row['id']);
        $target = identifier($row['entry']);
        return [
            'id' => $id,
            'kind' => 'entry',
            'target' => $target,
            'inputs' => selectedLinks($row['inputs'], $owner, 'inputs', $id),
            'parameters' => selectedLinks($row['parameters'], $owner, 'parameters', $id),
        ];
    }
    return keyedTargetStep($row, selectedLinks(...), $owner, $index);
}

/**
 * Verifies the 5B inspectable derive-public-address descriptor:
 *   raw-public-request-admission -> explicit intent router -> verified public-address routes + @network.
 *
 * @param array<string, array{plan: array<string, mixed>, report: \M05C3Lab\SemanticReport}> $verifiedRoutes
 * @param array<string, string> $entryTargets Entry-to-entry edges for cycle detection
 */
function verifyPublicEntryDescriptor(array $descriptor, array $verifiedRoutes, array &$entryEdges): array
{
    mapFields($descriptor, ['id', 'input', 'output', 'prelude', 'router']);
    $id = identifier($descriptor['id']);
    if ($id !== 'derive-public-address'
        || $descriptor['input'] !== 'raw-public-request'
        || $descriptor['output'] !== 'public-address-result'
    ) {
        throw new SemanticRejected('invalid-entry');
    }

    $rawRoot = new ProbeRootInput('request');
    $inputs = ['request' => new SemanticFact('raw-public-request', $rawRoot, requestOrigin: $rawRoot)];
    $outputs = $unused = [];

    $prelude = parseEntryStep($descriptor['prelude'], $id, 0);
    if ($prelude['kind'] === 'entry') {
        $entryEdges[$id][] = $prelude['target'];
        throw new SemanticRejected('invalid-prelude');
    }
    if ($prelude['kind'] !== 'capability' || $prelude['target'] !== 'raw-public-request-admission') {
        throw new SemanticRejected('invalid-prelude');
    }
    if ($prelude['parameters'] !== [] || count($prelude['inputs']) !== 1 || $prelude['inputs'][0]['port'] !== 'request') {
        throw new SemanticRejected('port-coverage');
    }
    $preludeIn = resolveDescriptorBinding($prelude['inputs'][0], $inputs, $outputs, $unused);
    if ($preludeIn->type !== 'raw-public-request' || $preludeIn->requestOrigin !== $rawRoot) {
        throw new SemanticRejected('expected-raw-public-request');
    }
    $outputs[$prelude['id']]['request'] = new SemanticFact(
        'admitted-public-request',
        new ProbeOutputOrigin([$id, $prelude['id']], 'request'),
        requestOrigin: $rawRoot,
    );
    $unused[$prelude['id']] = true;

    $router = $descriptor['router'];
    if (!is_array($router)) {
        throw new SemanticRejected('invalid-router');
    }
    mapFields($router, ['input', 'routes'], [], $id);
    $routerSource = selectedLinks([['request' => $router['input']]], $id, 'router')[0];
    $routerFact = resolveDescriptorBinding($routerSource, $inputs, $outputs, $unused);
    if ($routerFact->type !== 'admitted-public-request') {
        throw new SemanticRejected('expected-admitted-public-request');
    }
    if ($routerFact->requestOrigin !== $rawRoot) {
        throw new SemanticRejected('foreign-request');
    }
    if ($unused !== []) {
        throw new SemanticRejected('unused-step');
    }

    $routerRoutes = $router['routes'];
    if (!is_array($routerRoutes) || count($routerRoutes) !== count(REQUIRED_PUBLIC_ROUTES)) {
        throw new SemanticRejected('missing-route');
    }
    $boundRouter = [];
    foreach (REQUIRED_PUBLIC_ROUTES as $key => [$expectedNet, $expectedPolicy]) {
        if (!isset($routerRoutes[$key]) || !is_array($routerRoutes[$key])) {
            throw new SemanticRejected('missing-route');
        }
        $row = $routerRoutes[$key];
        // Disallow undeclared/dangling 'entry' fields on router rows (F3).
        mapFields($row, ['network', 'policy', 'definition', 'route', 'bindNetworkParameter'], [], $id);
        if ($row['network'] !== $expectedNet || $row['policy'] !== $expectedPolicy) {
            throw new SemanticRejected('router-policy-mismatch');
        }
        if (!$row['definition'] instanceof Network) {
            throw new SemanticRejected('invalid-network-definition');
        }
        if ($row['definition']->identifier !== $expectedNet) {
            throw new SemanticRejected('router-network-mismatch');
        }
        if (!isset($row['definition']->versionsByPolicy()[$expectedPolicy])) {
            throw new SemanticRejected('router-policy-mismatch');
        }
        if ($row['bindNetworkParameter'] !== true) {
            throw new SemanticRejected('missing-network-binding');
        }
        $routeKey = $row['route'];
        if (!is_string($routeKey) || !isset($verifiedRoutes[$routeKey])) {
            throw new SemanticRejected('missing-route');
        }
        $checked = $verifiedRoutes[$routeKey];
        if ($checked['report']->contract !== 'public-address') {
            throw new SemanticRejected('wrong-body');
        }
        // Verify BOTH terminal policy AND bound route network context match the router row (F1).
        if (($checked['report']->exports['result']->terminalPolicy ?? null) !== $expectedPolicy) {
            throw new SemanticRejected('router-policy-mismatch');
        }
        $planNetworkContext = $checked['report']->exports['result']->networkOrigin?->context ?? null;
        if ($planNetworkContext !== $expectedNet || $routeKey !== $key) {
            throw new SemanticRejected('router-network-mismatch');
        }
        $boundRouter[$key] = [
            'network' => $expectedNet,
            'policy' => $expectedPolicy,
            'definition' => $row['definition'],
            'route' => $routeKey,
            'plan' => $checked['plan'],
        ];
    }

    return [
        'id' => $id,
        'prelude' => $prelude,
        'router' => $boundRouter,
    ];
}

/**
 * Verifies the 5B inspectable derive-receiving-address descriptor:
 *   raw-receiving-request-admission -> 4A (or 4B comparison) workflow calling bound entry derive-public-address.
 *
 * @param array<string, SemanticFact> $extraRoots Used only by isolated multi-root adversarial harness
 */
function verifyReceivingEntryDescriptor(
    array $descriptor,
    array $boundEntries,
    array &$entryEdges,
    array $extraRoots = [],
    bool $allowMergedComparison = false,
): array {
    mapFields($descriptor, ['id', 'input', 'output', 'prelude', 'steps', 'outputs']);
    $id = identifier($descriptor['id']);
    if ($id !== 'derive-receiving-address'
        || $descriptor['input'] !== 'raw-receiving-request'
        || $descriptor['output'] !== 'receiving-address-result'
        || !is_array($descriptor['steps'])
        || !array_is_list($descriptor['steps'])
        || $descriptor['steps'] === []
    ) {
        throw new SemanticRejected('invalid-entry');
    }

    $rawRoot = new ProbeRootInput('request');
    $inputs = ['request' => new SemanticFact('raw-receiving-request', $rawRoot, requestOrigin: $rawRoot)] + $extraRoots;
    $outputs = $unused = [];

    $prelude = parseEntryStep($descriptor['prelude'], $id, 0);
    if ($prelude['kind'] !== 'capability' || $prelude['target'] !== 'raw-receiving-request-admission') {
        throw new SemanticRejected('invalid-prelude');
    }
    if ($prelude['parameters'] !== [] || count($prelude['inputs']) !== 1 || $prelude['inputs'][0]['port'] !== 'request') {
        throw new SemanticRejected('port-coverage');
    }
    $preludeIn = resolveDescriptorBinding($prelude['inputs'][0], $inputs, $outputs, $unused);
    if ($preludeIn->type !== 'raw-receiving-request' || $preludeIn->requestOrigin !== $rawRoot) {
        throw new SemanticRejected('expected-raw-receiving-request');
    }
    $outputs[$prelude['id']]['request'] = new SemanticFact(
        'admitted-receiving-request',
        new ProbeOutputOrigin([$id, $prelude['id']], 'request'),
        requestOrigin: $rawRoot,
    );
    $unused[$prelude['id']] = true;

    $steps = [];
    foreach ($descriptor['steps'] as $i => $row) {
        $step = parseEntryStep($row, $id, $i + 1);
        $name = $step['id'];
        if (isset($outputs[$name])) {
            throw new SemanticRejected('duplicate-step');
        }
        $kind = $step['kind'];
        $target = $step['target'];
        if ($kind === 'composition') {
            if ($target === 'public-address') {
                // Receiving MUST invoke the bound generic entry (with raw admission prelude),
                // never the admitted public-address route directly (PIP00010 parity).
                $arg = $step['inputs'][0] ?? null;
                if ($arg !== null) {
                    $fact = resolveDescriptorBinding($arg, $inputs, $outputs, $unused);
                    if ($fact->type !== 'admitted-public-request') {
                        throw new SemanticRejected('expected-admitted-public-request');
                    }
                }
                throw new SemanticRejected('generic-entry-required');
            }
            throw new SemanticRejected('unbound-call');
        }
        if ($kind === 'entry') {
            if (!isset($boundEntries[$target])) {
                throw new SemanticRejected('unknown-entry');
            }
            $entryEdges[$id][] = $target;
            $ports = ['request' => $boundEntries[$target]['input']];
            $outPort = 'result';
            $outType = $boundEntries[$target]['output'];
        } elseif ($kind === 'capability') {
            // Keep prelude capabilities exclusive to the entry prelude slot (F2),
            // and restrict workflow steps strictly to capabilities dispatchable by Runtime.
            if (isset(PRELUDE_CAPABILITIES[$target])) {
                throw new SemanticRejected('prelude-not-allowed-in-steps');
            }
            if (isset(RECEIVING_WORKFLOW_CAPABILITIES[$target])) {
                [$ports, $outPort, $outType] = RECEIVING_WORKFLOW_CAPABILITIES[$target];
            } elseif ($allowMergedComparison && isset(MERGED_RECEIVING_CAPABILITY[$target])) {
                [$ports, $outPort, $outType] = MERGED_RECEIVING_CAPABILITY[$target];
            } elseif (isset(MERGED_RECEIVING_CAPABILITY[$target])) {
                throw new SemanticRejected('disallowed-workflow-capability');
            } else {
                throw new SemanticRejected('unknown-capability');
            }
        } else {
            throw new SemanticRejected('invalid-kind');
        }

        $args = [];
        foreach ($step['inputs'] as $binding) {
            if (isset($args[$binding['port']])) {
                throw new SemanticRejected('duplicate-port');
            }
            $args[$binding['port']] = resolveDescriptorBinding($binding, $inputs, $outputs, $unused);
        }
        if ($step['parameters'] !== [] || count($args) !== count($ports)) {
            throw new SemanticRejected('port-coverage');
        }
        foreach ($ports as $port => $expectedType) {
            if (!isset($args[$port]) || $args[$port]->type !== $expectedType) {
                throw new SemanticRejected("expected-$expectedType");
            }
            if ($args[$port]->requestOrigin !== $args['request']->requestOrigin) {
                throw new SemanticRejected('foreign-request');
            }
        }
        $outputs[$name][$outPort] = new SemanticFact(
            $outType,
            new ProbeOutputOrigin([$id, $name], $outPort),
            requestOrigin: $args['request']->requestOrigin,
        );
        $unused[$name] = true;
        $steps[] = $step + ['output' => $outPort];
    }

    $exportBindings = selectedLinks($descriptor['outputs'], $id, 'outputs');
    $exportArgs = [];
    foreach ($exportBindings as $binding) {
        if (isset($exportArgs[$binding['port']])) {
            throw new SemanticRejected('duplicate-port');
        }
        $exportArgs[$binding['port']] = resolveDescriptorBinding($binding, $inputs, $outputs, $unused);
    }
    if (count($exportArgs) !== 1
        || !isset($exportArgs['result'])
        || $exportArgs['result']->type !== 'receiving-address-result'
        || $exportArgs['result']->requestOrigin !== $rawRoot
        || $exportBindings[0]['source'][0] !== 'output'
    ) {
        throw new SemanticRejected('invalid-export');
    }
    if ($unused !== []) {
        throw new SemanticRejected('unused-step');
    }

    return [
        'id' => $id,
        'prelude' => $prelude,
        'steps' => $steps,
        'outputs' => $exportBindings,
    ];
}

/**
 * Validates that every declared entry edge targets a known entry (rejecting dangling references, F3)
 * and that the entry dependency graph is acyclic.
 *
 * @param array<string, list<string>> $entryEdges
 */
function checkEntryAcyclicity(array $entryEdges): void
{
    $visiting = $visited = [];
    $dfs = static function (string $node) use (&$dfs, $entryEdges, &$visiting, &$visited): void {
        if (!array_key_exists($node, $entryEdges)) {
            throw new SemanticRejected('unknown-entry', "Unknown entry dependency '$node'");
        }
        if (isset($visiting[$node])) {
            throw new SemanticRejected('entry-cycle', "Cyclic entry dependency involving '$node'");
        }
        if (isset($visited[$node])) {
            return;
        }
        $visiting[$node] = true;
        foreach ($entryEdges[$node] as $next) {
            $dfs($next);
        }
        unset($visiting[$node]);
        $visited[$node] = true;
    };
    foreach (array_keys($entryEdges) as $node) {
        $dfs($node);
    }
}

/**
 * Unified 5B assembly verification in one single setup pass:
 *   1) C2 single-read + BoundedLineageChecker::verifyCatalogueRoutes() (+ A1 @network on admit)
 *   2) Inspectable derive-public-address descriptor (prelude + explicit intent router)
 *   3) Inspectable derive-receiving-address descriptor (prelude + 4A workflow -> bound generic entry)
 *   4) Entry-level acyclicity & known-destination check
 */
function verifyCompleteAssembly(
    array $routeSource,
    array $routeSpecs,
    array $publicDescriptor,
    array $receivingDescriptor,
    bool $withSeparateDepth = false,
    bool $bindAdmitNetwork = true,
    bool $allowMergedComparison = false,
): array {
    $verifiedRoutes = verifyPublicRoutes($routeSource, $routeSpecs, $withSeparateDepth, $bindAdmitNetwork);
    $entryEdges = [
        'derive-public-address' => [],
        'derive-receiving-address' => [],
    ];
    $publicEntry = verifyPublicEntryDescriptor($publicDescriptor, $verifiedRoutes, $entryEdges);
    $boundEntries = [
        'derive-public-address' => [
            'input' => 'raw-public-request',
            'output' => 'public-address-result',
        ],
    ];
    $receivingEntry = verifyReceivingEntryDescriptor(
        $receivingDescriptor,
        $boundEntries,
        $entryEdges,
        [],
        $allowMergedComparison,
    );
    checkEntryAcyclicity($entryEdges);

    return [
        'routes' => $verifiedRoutes,
        'entries' => [
            'derive-public-address' => $publicEntry,
            'derive-receiving-address' => $receivingEntry,
        ],
    ];
}

// Runtime doubles driven strictly from the verified 5B assembly descriptors (single source of truth).

function coordinate(mixed $value): int
{
    if (!is_int($value) || $value < 0 || $value > 2147483647) {
        throw new \DomainException('PATH_BOUNDS');
    }
    return $value;
}

final class Runtime
{
    public static int $globalInvocations = 0;

    public array $trace = [];
    public array $lookups = [];
    public array $genericInputs = [];
    public array $boundRouteNetworks = [];

    /**
     * @param array<string, Network> $networks
     * @param list<array{0: array{0: string, 1: string, 2: int}, 1: string, 2?: int}> $rows
     */
    public function __construct(
        private readonly array $assembly,
        private readonly array $networks,
        private readonly array $rows,
        private readonly array $resultFault = [],
        private readonly bool $providerDown = false,
    ) {}

    public function derivePublic(mixed $network, mixed $policy, mixed $key, mixed $path): array
    {
        return $this->runPublicEntry(compact('network', 'policy', 'key', 'path'));
    }

    public function receive(mixed $network, mixed $account, mixed $index, mixed $policy): array
    {
        return $this->runReceivingEntry(compact('network', 'account', 'index', 'policy'));
    }

    private function definition(mixed $network): Network
    {
        if (!$network instanceof Network) {
            throw new \DomainException('MALFORMED_INPUT');
        }
        $bound = $this->networks[$network->identifier] ?? throw new \DomainException('UNSUPPORTED_INTENT');
        if (!$bound->semanticallyEquals($network)) {
            throw new \DomainException('INVALID_DEFINITION');
        }
        return $bound;
    }

    private function admitRaw(array $raw, bool $public): array
    {
        $network = $this->definition($raw['network']);
        if ($public) {
            $path = $raw['path'];
            if (!is_array($path) || $path === [] || count($path) > 255 || !array_is_list($path)) {
                throw new \DomainException('PATH_BOUNDS');
            }
            $owned = [];
            foreach ($path as $child) {
                $owned[] = coordinate($child);
            }
            $fields = ['path' => $owned];
        } else {
            $fields = ['account' => coordinate($raw['account']), 'index' => coordinate($raw['index'])];
        }
        $policy = $raw['policy'];
        if (!is_string($policy)) {
            throw new \DomainException('MALFORMED_INPUT');
        }
        if (!in_array($policy, ['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'], true)) {
            throw new \DomainException('UNSUPPORTED_INTENT');
        }
        if ($public) {
            $key = $raw['key'];
            if (!is_string($key) || $key === '' || strlen($key) > 160) {
                throw new \DomainException('MALFORMED_INPUT');
            }
            $fields['key'] = $key;
        }
        return compact('network', 'policy') + $fields;
    }

    private function keyFor(Network $network, string $policy, int $account): string
    {
        $tuple = [$this->definition($network)->identifier, $policy, $account];
        $this->lookups[] = $tuple;
        foreach ($this->rows as $row) {
            if ($tuple === $row[0]) {
                return $row[1];
            }
        }
        throw new \DomainException('MISSING_ACCOUNT_MAPPING');
    }

    private function keyDepthForFixture(string $key): int
    {
        return $key === 'fixture-key-depth-254' ? 254 : 3;
    }

    private function select(array $r): string
    {
        return $this->keyFor($r['network'], $r['policy'], $r['account']);
    }

    private function prepare(array $r, string $key): array
    {
        return ['network' => $r['network'], 'policy' => $r['policy'], 'key' => $key, 'path' => [0, $r['index']]];
    }

    private function runPublicEntry(array $raw): array
    {
        ++self::$globalInvocations;
        $this->genericInputs[] = $raw;
        $entry = $this->assembly['entries']['derive-public-address'];
        $this->trace[] = $entry['prelude']['target'];
        $admitted = $this->admitRaw($raw, true);

        $routeKey = $admitted['network']->identifier . '/' . $admitted['policy'];
        $route = $entry['router'][$routeKey] ?? throw new \DomainException('UNSUPPORTED_INTENT');
        // Explicit @network bound from the verified router entry (A1 + 5B).
        $boundNetwork = $route['definition'];
        $this->boundRouteNetworks[] = $boundNetwork->identifier;

        $this->trace[] = 'public-address';
        $this->trace[] = 'extended-public-key-admission';
        if ($this->providerDown) {
            throw new \DomainException('PROVIDER_FAILURE');
        }
        if (!in_array($admitted['key'], ['fixture-key', 'fixture-key-depth-254'], true)) {
            throw new \DomainException('MALFORMED_INPUT');
        }
        $importedDepth = $this->keyDepthForFixture($admitted['key']);

        // 2C: mandatory pre-HMAC remaining-depth guard inside ckd-public-path.
        $this->trace[] = 'ckd-public-path';
        if (count($admitted['path']) > 255 - $importedDepth) {
            throw new \DomainException('PATH_BOUNDS');
        }

        return $this->afterDerivation($boundNetwork->identifier, $admitted['policy'], $admitted['path']);
    }

    private function afterDerivation(string $network, string $policy, array $path): array
    {
        $this->trace[] = 'public-address-result';
        return $this->resultFault + compact('network', 'policy') + [
            'relativePath' => $path,
            'address' => 'fixture-' . implode('-', $path),
        ];
    }

    // Negative control only: pretend the account source cached an admitted node
    // while the provider was healthy, bypassing derive-public-address admission.
    public function shortcut(array $raw): array
    {
        ++self::$globalInvocations;
        $admitted = $this->admitRaw($raw, false);
        $generic = $this->prepare($admitted, $this->select($admitted));
        return $this->finish($admitted, $this->afterDerivation(
            $generic['network']->identifier,
            $generic['policy'],
            $generic['path'],
        ));
    }

    private function finish(array $r, array $generic): array
    {
        if ($generic['network'] !== $r['network']->identifier
            || $generic['policy'] !== $r['policy']
            || $generic['relativePath'] !== [0, $r['index']]
        ) {
            // Provisional C6 category for unexpected owned invariant violation.
            throw new \DomainException('INTERNAL_FAILURE');
        }
        return [
            'address' => $generic['address'],
            'network' => $generic['network'],
            'policy' => $r['policy'],
            'account' => $r['account'],
            'branch' => 0,
            'index' => $r['index'],
        ];
    }

    private function runReceivingEntry(array $raw): array
    {
        ++self::$globalInvocations;
        $entry = $this->assembly['entries']['derive-receiving-address'];
        $this->trace[] = $entry['prelude']['target'];
        $admitted = $this->admitRaw($raw, false);

        $outputs = [$entry['prelude']['id'] => ['request' => $admitted]];
        $inputs = ['request' => $raw];
        foreach ($entry['steps'] as $step) {
            $args = [];
            foreach ($step['inputs'] as $binding) {
                $src = $binding['source'];
                $args[$binding['port']] = $src[0] === 'input'
                    ? $inputs[$src[1]]
                    : $outputs[$src[1]][$src[2]];
            }
            $target = $step['target'];
            $this->trace[] = $target;
            $outputs[$step['id']][$step['output']] = match ($target) {
                'account-key-selection' => $this->select($args['request']),
                'receiving-public-request' => $this->prepare($args['request'], $args['key']),
                'select-and-prepare' => $this->prepare($args['request'], $this->select($args['request'])),
                'derive-public-address' => $this->runPublicEntry($args['request']),
                'receiving-address-result' => $this->finish($args['request'], $args['generic']),
            };
        }
        $exportSrc = $entry['outputs'][0]['source'];
        return $outputs[$exportSrc[1]][$exportSrc[2]];
    }
}
