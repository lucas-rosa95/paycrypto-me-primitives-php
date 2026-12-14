<?php
declare(strict_types=1);

namespace M05C3Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\ProbeOriginBuild;
use M05C2Lab\ProbeOutputOrigin;
use M05C2Lab\ProbeRootInput;
use M05C2Lab\ProbeRootParameter;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
require_once __DIR__ . '/c3-lab/semantic-checker.php';

$c3Checks = [];
$check = static function (string $name, callable $test) use (&$c3Checks): void {
    if ($test() !== true) {
        throw new \RuntimeException('C3 control failed: ' . $name);
    }
    $c3Checks[] = $name;
};
$rejectsSemantic = static function (string $name, string $expectedReason, callable $test) use ($check): void {
    $check($name, static function () use ($expectedReason, $test): bool {
        try {
            $test();
        } catch (SemanticRejected $error) {
            return $error->reason === $expectedReason;
        }
        return false;
    });
};

// Zero-invocation counter: semantic setup must reject before any capability runs.
$invocations = 0;
$admitAndVerify = static function (
    array $source,
    string $root,
    array $targets,
    string $network,
    string $contract,
    ?string $expectedPolicy = null,
) use (&$invocations): SemanticReport {
    $plan = \M05C2Lab\admitSelected(
        $source,
        $root,
        ['targets' => $targets],
        $network,
        'c3-semantic',
        ProbeOriginBuild::WithNodeRecords
    );
    $report = BoundedLineageChecker::verify($plan, $contract, $expectedPolicy);
    // Only reached after semantic setup succeeds.
    $invocations++;
    return $report;
};

$selected = require __DIR__ . '/authoring-lab/selected.php';
$byId = array_flip(array_column($selected, 'id'));

$terminalToPolicy = [
    'p2pkh-address' => 'p2pkh',
    'nested-witness-address' => 'p2sh-p2wpkh',
    'native-witness-address' => 'p2wpkh',
];

// 1. Admit all 8 valid reference plans (hash160, 6 mainnet/testnet routes, pair).
$beforeInvocations = $invocations;
foreach ($cases as $index => [$root, $targets, $network]) {
    $contract = $selected[$byId[$root]]['contract'];
    $expectedPolicy = $root === 'public-address' ? $terminalToPolicy[$targets[0]['composition']] : null;
    $check("admits-valid-reference-case-$index-$root-$network", static function () use (
        $admitAndVerify, $selected, $root, $targets, $network, $contract, $expectedPolicy
    ): bool {
        $report = $admitAndVerify($selected, $root, $targets, $network, $contract, $expectedPolicy);
        return $report->checker === 'bounded-lineage' && $report->contract === $contract && $report->visitedNodeKeys !== [];
    });
}
$check('all-8-valid-plans-reached-post-setup', static fn (): bool => $invocations - $beforeInvocations === 8);

// Helper to verify setup rejection without incrementing $invocations.
$rejectsBeforeInvocation = static function (string $name, string $expectedReason, callable $run) use (&$invocations, $check): void {
    $check($name, static function () use ($expectedReason, $run, &$invocations): bool {
        $before = $invocations;
        try {
            $run();
        } catch (SemanticRejected $error) {
            return $error->reason === $expectedReason && $invocations === $before;
        }
        return false;
    });
};

$p2pkhTargets = [['at' => ['encode'], 'composition' => 'p2pkh-address']];
$p2shTargets = [['at' => ['encode'], 'composition' => 'nested-witness-address']];
$p2wpkhTargets = [['at' => ['encode'], 'composition' => 'native-witness-address']];

// 2. SHA256 -> SHA256 falsely labeled hash160 (standalone & inside public-address).
$shaSha = $selected;
$shaSha[$byId['hash160']]['steps'][1] = [
    'id' => 'ripe',
    'capability' => 'sha256',
    'inputs' => [['bytes' => ['step' => 'sha', 'output' => 'digest']]],
    'parameters' => [],
];
$rejectsBeforeInvocation('reject-sha256-sha256-as-hash160', 'invalid-hash160-lineage', static fn () =>
    $admitAndVerify($shaSha, 'hash160', [], 'mainnet', 'hash160'));
$rejectsBeforeInvocation('reject-sha256-sha256-inside-p2pkh', 'invalid-key-hash-lineage', static fn () =>
    $admitAndVerify($shaSha, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh'));

// 2b. RIPEMD160 alone (missing SHA256) falsely labeled hash160.
$ripeOnly = $selected;
$ripeOnly[$byId['hash160']]['steps'] = [[
    'id' => 'ripe',
    'capability' => 'ripemd160',
    'inputs' => [['bytes' => ['input' => 'bytes']]],
    'parameters' => [],
]];
$rejectsBeforeInvocation('reject-ripemd160-only-as-hash160', 'invalid-hash160-lineage', static fn () =>
    $admitAndVerify($ripeOnly, 'hash160', [], 'mainnet', 'hash160'));
$rejectsBeforeInvocation('reject-ripemd160-only-inside-p2wpkh', 'invalid-witness-program-lineage', static fn () =>
    $admitAndVerify($ripeOnly, 'public-address', $p2wpkhTargets, 'mainnet', 'public-address', 'p2wpkh'));

// 3. derive.node -> admit.node projection mutation (probe-resolved-projection.php carry-forward).
$admitKeyMutation = $selected;
$admitKeyMutation[$byId['public-address']]['steps'][3]['inputs'][0]['bytes']['from']['step'] = 'admit';
foreach ([
    ['p2pkh', $p2pkhTargets, 'invalid-key-hash-lineage'],
    ['p2sh-p2wpkh', $p2shTargets, 'invalid-key-hash-lineage'],
    ['p2wpkh', $p2wpkhTargets, 'invalid-witness-program-lineage'],
] as [$policy, $targets, $reason]) {
    $rejectsBeforeInvocation("reject-admit-node-key-mutation-$policy", $reason, static fn () =>
        $admitAndVerify($admitKeyMutation, 'public-address', $targets, 'mainnet', 'public-address', $policy));
}

// 4. p2pkhVersion -> p2shVersion role swap in P2PKH (including equal-byte fixture!).
$equalByteNetworks = [
    'mainnet' => ['p2pkhVersion' => "\x00", 'p2shVersion' => "\x05", 'segwitHrp' => 'bc'],
    'equal-byte-fixture' => ['p2pkhVersion' => "\x00", 'p2shVersion' => "\x00", 'segwitHrp' => 'eq'],
];
$check('equal-byte-fixture-has-identical-version-bytes', static fn (): bool =>
    $equalByteNetworks['equal-byte-fixture']['p2pkhVersion'] === $equalByteNetworks['equal-byte-fixture']['p2shVersion']);
$check('admits-unmodified-p2pkh-on-equal-byte-fixture', static fn (): bool =>
    $admitAndVerify($selected, 'public-address', $p2pkhTargets, 'equal-byte-fixture', 'public-address', 'p2pkh')->contract === 'public-address');

$p2pkhRoleSwap = $selected;
$p2pkhRoleSwap[$byId['p2pkh-address']]['steps'][0]['parameters'][0]['version']['field'] = 'p2shVersion';
$rejectsBeforeInvocation('reject-p2pkh-version-role-swap-mainnet', 'parameter-role-mismatch', static fn () =>
    $admitAndVerify($p2pkhRoleSwap, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh'));
$rejectsBeforeInvocation('reject-p2pkh-version-role-swap-equal-bytes', 'parameter-role-mismatch', static fn () =>
    $admitAndVerify($p2pkhRoleSwap, 'public-address', $p2pkhTargets, 'equal-byte-fixture', 'public-address', 'p2pkh'));

// Symmetric check: p2shVersion -> p2pkhVersion swap in P2SH-P2WPKH (also on equal-byte fixture).
$p2shRoleSwap = $selected;
$p2shRoleSwap[$byId['nested-witness-address']]['steps'][2]['parameters'][0]['version']['field'] = 'p2pkhVersion';
$rejectsBeforeInvocation('reject-p2sh-version-role-swap-equal-bytes', 'parameter-role-mismatch', static fn () =>
    $admitAndVerify($p2shRoleSwap, 'public-address', $p2shTargets, 'equal-byte-fixture', 'public-address', 'p2sh-p2wpkh'));

// 5. Binding P2SH scriptHash directly to 20-byte keyhash.digest (bypassing redeem script).
$p2shDirectKeyHash = $selected;
$p2shDirectKeyHash[$byId['nested-witness-address']]['steps'] = [
    [
        'id' => 'payload',
        'capability' => 'p2sh-payload',
        'inputs' => [['scriptHash' => ['input' => 'keyHash']]],
        'parameters' => [['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2shVersion']]],
    ],
    [
        'id' => 'encode',
        'capability' => 'base58check-encode',
        'inputs' => [['payload' => ['step' => 'payload', 'output' => 'payload']]],
        'parameters' => [],
    ],
];
$rejectsBeforeInvocation('reject-p2sh-direct-keyhash-as-scripthash', 'invalid-script-hash-lineage', static fn () =>
    $admitAndVerify($p2shDirectKeyHash, 'public-address', $p2shTargets, 'mainnet', 'public-address', 'p2sh-p2wpkh'));

// 6. Binding P2WPKH program to unrelated 20-byte digests or wrong HRP role.
// 6a. P2WPKH program <- scripthash.digest (HASH160 of 0014+keyHash instead of derived-key HASH160).
$p2wpkhScriptHash = $selected;
$p2wpkhScriptHash[$byId['native-witness-address']]['steps'] = [
    [
        'id' => 'script',
        'capability' => 'witness-v0-keyhash-script',
        'inputs' => [['keyHash' => ['input' => 'keyHash']]],
        'parameters' => [],
    ],
    [
        'id' => 'scripthash',
        'composition' => 'hash160',
        'inputs' => [['bytes' => ['step' => 'script', 'output' => 'script']]],
        'parameters' => [],
    ],
    [
        'id' => 'encode',
        'capability' => 'segwit-v0-keyhash-encode',
        'inputs' => [['program' => ['step' => 'scripthash', 'output' => 'digest']]],
        'parameters' => [['hrp' => ['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']]],
    ],
];
$rejectsBeforeInvocation('reject-p2wpkh-program-from-scripthash', 'invalid-witness-program-lineage', static fn () =>
    $admitAndVerify($p2wpkhScriptHash, 'public-address', $p2wpkhTargets, 'mainnet', 'public-address', 'p2wpkh'));

// 6b. P2WPKH program <- double HASH160(keyHash).
$p2wpkhDoubleHash = $selected;
$p2wpkhDoubleHash[$byId['native-witness-address']]['steps'] = [
    [
        'id' => 'rehash',
        'composition' => 'hash160',
        'inputs' => [['bytes' => ['input' => 'keyHash']]],
        'parameters' => [],
    ],
    [
        'id' => 'encode',
        'capability' => 'segwit-v0-keyhash-encode',
        'inputs' => [['program' => ['step' => 'rehash', 'output' => 'digest']]],
        'parameters' => [['hrp' => ['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']]],
    ],
];
$rejectsBeforeInvocation('reject-p2wpkh-program-from-double-hash160', 'invalid-witness-program-lineage', static fn () =>
    $admitAndVerify($p2wpkhDoubleHash, 'public-address', $p2wpkhTargets, 'mainnet', 'public-address', 'p2wpkh'));

// 6c. P2WPKH hrp <- p2pkhVersion / p2shVersion.
$p2wpkhWrongHrp = $selected;
$p2wpkhWrongHrp[$byId['native-witness-address']]['steps'][0]['parameters'][0]['hrp']['field'] = 'p2pkhVersion';
$rejectsBeforeInvocation('reject-p2wpkh-wrong-hrp-role', 'parameter-role-mismatch', static fn () =>
    $admitAndVerify($p2wpkhWrongHrp, 'public-address', $p2wpkhTargets, 'mainnet', 'public-address', 'p2wpkh'));

// 7. Co-reference & structural-admission edge cases.
// 7a. depth checked against a second admit2.node while derive uses admit.node.
$unmatchedDepth = $selected;
$admit2 = $unmatchedDepth[$byId['public-address']]['steps'][0];
$admit2['id'] = 'admitTwo';
array_splice($unmatchedDepth[$byId['public-address']]['steps'], 1, 0, [$admit2]);
$unmatchedDepth[$byId['public-address']]['steps'][2]['inputs'][0]['node']['step'] = 'admitTwo';
$rejectsBeforeInvocation('reject-depth-checked-on-different-admit-node', 'unmatched-depth-node', static fn () =>
    $admitAndVerify($unmatchedDepth, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh'));

// 7b. Unused extra-policy step inside native-witness-address (dead capability node).
$extraBranch = $selected;
array_unshift($extraBranch[$byId['native-witness-address']]['steps'], [
    'id' => 'unusedPayload',
    'capability' => 'p2pkh-payload',
    'inputs' => [['keyHash' => ['input' => 'keyHash']]],
    'parameters' => [['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2pkhVersion']]],
]);
$rejectsBeforeInvocation('reject-unused-extra-policy-node', 'unused-capability-node', static fn () =>
    $admitAndVerify($extraBranch, 'public-address', $p2wpkhTargets, 'mainnet', 'public-address', 'p2wpkh'));

// 7c. Policy-to-terminal intent mismatch (p2pkh intent wired to nested-witness-address).
$rejectsBeforeInvocation('reject-policy-terminal-mismatch', 'policy-terminal-mismatch', static fn () =>
    $admitAndVerify($selected, 'public-address', $p2shTargets, 'mainnet', 'public-address', 'p2pkh'));

// 7d. Direct @network parameter passed to leaf capability without role projection.
$directNetworkLeaf = $selected;
$directNetworkLeaf[$byId['p2pkh-address']]['steps'][0]['parameters'][0]['version'] = ['parameter' => 'network'];
$rejectsBeforeInvocation('reject-direct-network-on-leaf-capability', 'parameter-role-mismatch', static fn () =>
    $admitAndVerify($directNetworkLeaf, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh'));

// 7e. Forwarded nested projection (C2 syntactic check allows ['from' => ['input' => 'bytes'], 'field' => 'publicKey']
// when parent already forwarded a ProbeFieldProjection into 'bytes').
$nestedForward = $selected;
$nestedForward[$byId['hash160']]['steps'][0]['inputs'][0]['bytes'] = ['from' => ['input' => 'bytes'], 'field' => 'publicKey'];
$rejectsBeforeInvocation('reject-forwarded-nested-projection', 'nested-projection', static fn () =>
    $admitAndVerify($nestedForward, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh'));

// 7f. Mismatched request context across admit/depth/result (synthetic 2-request contract).
$twoReqContracts = \M05C2Lab\contracts();
$twoReqContracts['two-request-address'] = \M05C2Lab\signature(
    ['request' => 'request', 'otherRequest' => 'request'],
    ['network' => 'network'],
    ['result' => 'result']
);
$twoReqSemantic = semanticCatalogue();
$twoReqSemantic['contracts']['two-request-address'] = [
    'inputs' => ['request' => 'admitted-public-request', 'otherRequest' => 'admitted-public-request'],
    'parameters' => ['network' => 'network-context'],
    'outputs' => ['result' => 'public-address-result'],
    'allowZeroStepExport' => false,
];
$twoReqFlows = \M05C2Lab\indexedFlows(array_map(static fn ($flow, $idx) => \M05C2Lab\selectedFlow($flow, $idx), $selected, array_keys($selected)));
$twoReqFlow = $twoReqFlows['public-address'];
$twoReqFlow['id'] = 'two-request-address';
$twoReqFlow['contract'] = 'two-request-address';
$twoReqFlow['inputs'] = $twoReqContracts['two-request-address']['inputs'];
// Admit/depth use 'otherRequest', while final result claims 'request'.
$twoReqFlow['steps'][0]['inputs'][0]['source'] = ['input', 'otherRequest'];
$twoReqFlow['steps'][1]['inputs'][1]['source'] = ['input', 'otherRequest'];
$twoReqFlows['two-request-address'] = $twoReqFlow;
$twoReqPlan = \M05C2Lab\resolvePlan(
    $twoReqFlows,
    'two-request-address',
    $p2pkhTargets,
    'mainnet',
    $twoReqContracts,
    'two-request-control',
    ProbeOriginBuild::WithNodeRecords
);
$rejectsSemantic('reject-mismatched-request-context-in-result', 'mismatched-request-context', static fn () =>
    BoundedLineageChecker::verify($twoReqPlan, 'two-request-address', 'p2pkh', $twoReqSemantic));

// 7g. Direct-call adversarial controls: undeclared extra ports on nodes and exports must be rejected.
$validHashPlan = \M05C2Lab\admitSelected($selected, 'hash160', ['targets' => []], 'mainnet', 'extra-port', ProbeOriginBuild::WithNodeRecords);
$extraInputPlan = $validHashPlan;
$origSha = $validHashPlan['nodes'][0];
$extraInputPlan['nodes'][0] = new ProbeCapabilityNode(
    $origSha->at,
    $origSha->capability,
    $origSha->inputs + ['extra' => new ProbeRootInput('bytes')],
    $origSha->parameters,
);
$rejectsSemantic('reject-direct-extra-input-port', 'unknown-input-port', static fn () =>
    BoundedLineageChecker::verify($extraInputPlan, 'hash160'));

$extraParamPlan = $validHashPlan;
$extraParamPlan['nodes'][0] = new ProbeCapabilityNode(
    $origSha->at,
    $origSha->capability,
    $origSha->inputs,
    $origSha->parameters + ['extraParam' => new ProbeRootInput('bytes')],
);
$rejectsSemantic('reject-direct-extra-parameter-port', 'unknown-parameter-port', static fn () =>
    BoundedLineageChecker::verify($extraParamPlan, 'hash160'));

$extraExportPlan = $validHashPlan;
$extraExportPlan['outputs']['extraExport'] = $validHashPlan['outputs']['digest'];
$rejectsSemantic('reject-direct-extra-export-port', 'unknown-export-port', static fn () =>
    BoundedLineageChecker::verify($extraExportPlan, 'hash160'));

// 7h. F1 — Nested subcomposition contract verification (verifyCatalogueFlow).
$indexSource = static function (array $source): array {
    $flows = [];
    foreach ($source as $idx => $entry) {
        \M05C2Lab\indexFlow($flows, \M05C2Lab\selectedFlow($entry, $idx));
    }
    return $flows;
};
$indexedSelected = $indexSource($selected);
foreach ($cases as $index => [$root, $targets, $network]) {
    $expectedPolicy = $root === 'public-address' ? $terminalToPolicy[$targets[0]['composition']] : null;
    $check("f1-catalogue-flow-admits-reference-case-$index-$root-$network", static function () use (
        $indexedSelected, $root, $targets, $network, $expectedPolicy
    ): bool {
        $report = BoundedLineageChecker::verifyCatalogueFlow($indexedSelected, $root, $targets, $network, $expectedPolicy);
        return $report->checker === 'bounded-lineage' && $report->visitedNodeKeys !== [];
    });
}

// F1 counterexample: outer(SHA256) -> inner(RIPEMD160-only falsely labeled contract='hash160').
// Flattening hides the intermediate boundary, so verify() alone admits it; verifyCatalogueFlow() rejects inner.
$splitFakeHash = $selected;
$splitFakeHash[] = [
    'id' => 'fake-inner-hash160',
    'contract' => 'hash160',
    'steps' => [[
        'id' => 'ripe',
        'capability' => 'ripemd160',
        'inputs' => [['bytes' => ['input' => 'bytes']]],
        'parameters' => [],
    ]],
    'outputs' => [['digest' => ['step' => 'ripe', 'output' => 'digest']]],
];
$splitFakeHash[] = [
    'id' => 'outer-split-hash160',
    'contract' => 'hash160',
    'steps' => [
        [
            'id' => 'sha',
            'capability' => 'sha256',
            'inputs' => [['bytes' => ['input' => 'bytes']]],
            'parameters' => [],
        ],
        [
            'id' => 'finish',
            'composition' => 'fake-inner-hash160',
            'inputs' => [['bytes' => ['step' => 'sha', 'output' => 'digest']]],
            'parameters' => [],
        ],
    ],
    'outputs' => [['digest' => ['step' => 'finish', 'output' => 'digest']]],
];
$indexedSplitFake = $indexSource($splitFakeHash);
$flattenedSplitFake = \M05C2Lab\resolvePlan($indexedSplitFake, 'outer-split-hash160', [], 'mainnet', null, 'f1-flat', ProbeOriginBuild::WithNodeRecords);
$check('f1-flattened-only-cannot-see-false-inner-hash160-contract', static fn (): bool =>
    BoundedLineageChecker::verify($flattenedSplitFake, 'hash160')->contract === 'hash160');
$rejectsSemantic('f1-catalogue-flow-rejects-false-inner-hash160-standalone', 'invalid-hash160-lineage', static fn () =>
    BoundedLineageChecker::verifyCatalogueFlow($indexedSplitFake, 'outer-split-hash160', [], 'mainnet'));

// Also test the split fake hash160 nested inside public-address.keyhash.
$splitFakeInAddress = $splitFakeHash;
$splitFakeInAddress[$byId['public-address']]['steps'][3]['composition'] = 'outer-split-hash160';
$rejectsSemantic('f1-catalogue-flow-rejects-false-inner-hash160-in-public-address', 'invalid-hash160-lineage', static fn () =>
    BoundedLineageChecker::verifyCatalogueFlow($indexSource($splitFakeInAddress), 'public-address', $p2pkhTargets, 'mainnet', 'p2pkh'));

// Cross-catalogue isolation: verifying a valid catalogue first cannot poison a second catalogue
// that reuses the EXACT SAME composition ID ('hash160') with a false RIPEMD160-only body.
$check('f1-cross-catalogue-isolation-valid-first-then-malicious-rejected', static function () use ($indexedSelected, $selected, $byId, $indexSource, $p2pkhTargets): bool {
    BoundedLineageChecker::verifyCatalogueFlow($indexedSelected, 'public-address', $p2pkhTargets, 'mainnet', 'p2pkh');
    $sameIdMalicious = $selected;
    // Replace the body of 'hash160' itself with RIPEMD160-only and feed it from SHA256 in an outer wrapper.
    $sameIdMalicious[$byId['hash160']]['steps'] = [
        ['id' => 'ripe', 'capability' => 'ripemd160', 'inputs' => [['bytes' => ['input' => 'bytes']]], 'parameters' => []],
    ];
    $sameIdMalicious[] = [
        'id' => 'outer-same-id-hash160',
        'contract' => 'hash160',
        'steps' => [
            ['id' => 'sha', 'capability' => 'sha256', 'inputs' => [['bytes' => ['input' => 'bytes']]], 'parameters' => []],
            ['id' => 'inner', 'composition' => 'hash160', 'inputs' => [['bytes' => ['step' => 'sha', 'output' => 'digest']]], 'parameters' => []],
        ],
        'outputs' => [['digest' => ['step' => 'inner', 'output' => 'digest']]],
    ];
    $sameIdMalicious[$byId['public-address']]['steps'][3]['composition'] = 'outer-same-id-hash160';
    try {
        BoundedLineageChecker::verifyCatalogueFlow($indexSource($sameIdMalicious), 'public-address', $p2pkhTargets, 'mainnet', 'p2pkh');
    } catch (SemanticRejected $e) {
        return $e->reason === 'invalid-hash160-lineage';
    }
    return false;
});

// 7i. F2 — Direct-call adversarial node path validation (duplicate, NUL-collision, empty/bad segments).
// F2a. Duplicate ['sha'] dead-node evasion (first ['sha'] is dead, second ['sha'] overwrites $produced/$nodeDeps).
$dupShaPlan = $validHashPlan;
$dupShaPlan['nodes'] = [$origSha, $origSha, $validHashPlan['nodes'][1]];
$rejectsSemantic('f2-reject-duplicate-sha-dead-node-evasion', 'duplicate-node-path', static fn () =>
    BoundedLineageChecker::verify($dupShaPlan, 'hash160'));

// F2b. NUL-collision ['a', 'b'] vs ["a\0b"] on $node->at AND on ProbeOutputOrigin::$path.
$nulAtPlan = [
    'nodes' => [
        new ProbeCapabilityNode(['a', 'b'], 'sha256', ['bytes' => new ProbeRootInput('bytes')], []),
        new ProbeCapabilityNode(["a\0b"], 'ripemd160', ['bytes' => new ProbeOutputOrigin(['a', 'b'], 'digest')], []),
    ],
    'outputs' => ['digest' => new ProbeOutputOrigin(["a\0b"], 'digest')],
];
$rejectsSemantic('f2-reject-nul-segment-in-node-at', 'invalid-node-path', static fn () =>
    BoundedLineageChecker::verify($nulAtPlan, 'hash160'));

$nulOriginPlan = [
    'nodes' => [
        new ProbeCapabilityNode(['a', 'b'], 'sha256', ['bytes' => new ProbeRootInput('bytes')], []),
        new ProbeCapabilityNode(['ripe'], 'ripemd160', ['bytes' => new ProbeOutputOrigin(["a\0b"], 'digest')], []),
    ],
    'outputs' => ['digest' => new ProbeOutputOrigin(['ripe'], 'digest')],
];
$rejectsSemantic('f2-reject-nul-segment-in-output-origin', 'invalid-node-path', static fn () =>
    BoundedLineageChecker::verify($nulOriginPlan, 'hash160'));

// F2c. Duplicate ['admit'] co-reference bypass.
$validP2pkhPlan = \M05C2Lab\admitSelected($selected, 'public-address', ['targets' => $p2pkhTargets], 'mainnet', 'f2-admit', ProbeOriginBuild::WithNodeRecords);
$dupAdmitPlan = $validP2pkhPlan;
array_splice($dupAdmitPlan['nodes'], 1, 0, [$validP2pkhPlan['nodes'][0]]);
$rejectsSemantic('f2-reject-duplicate-admit-coreference-bypass', 'duplicate-node-path', static fn () =>
    BoundedLineageChecker::verify($dupAdmitPlan, 'public-address', 'p2pkh'));

// F2d. Empty [] path and malformed segment ([""], [123]).
foreach (['empty' => [], 'empty-segment' => [''], 'non-string-segment' => [123]] as $label => $badPath) {
    $badPathPlan = $validHashPlan;
    $badPathPlan['nodes'][0] = new ProbeCapabilityNode($badPath, 'sha256', $origSha->inputs, []);
    $rejectsSemantic("f2-reject-invalid-node-path-$label", 'invalid-node-path', static fn () =>
        BoundedLineageChecker::verify($badPathPlan, 'hash160'));
}

// 7j. F5 — Fail closed when expectedPolicy is omitted (null) on public-address.
$rejectsSemantic('f5-reject-null-expected-policy-on-public-address', 'missing-expected-policy', static fn () =>
    BoundedLineageChecker::verify($validP2pkhPlan, 'public-address', null));

// 7k. F6 — $networkParameterType override must NOT bypass undeclared 'network' parameter check.
$badTwoResultsPlan = [
    'nodes' => [
        new ProbeCapabilityNode(['left'], 'make-result', ['address' => new ProbeRootParameter('network', 'mainnet')], []),
        new ProbeCapabilityNode(['right'], 'second-result-fixture', ['address' => new ProbeRootInput('address')], []),
    ],
    'outputs' => [
        'first' => new ProbeOutputOrigin(['left'], 'result'),
        'second' => new ProbeOutputOrigin(['right'], 'result'),
    ],
];
foreach (['network-context', 'p2pkh-network-bundle'] as $overrideType) {
    $rejectsSemantic("f6-reject-undeclared-network-param-with-override-$overrideType", 'unknown-root-parameter', static fn () =>
        BoundedLineageChecker::verify($badTwoResultsPlan, 'two-results', null, null, $overrideType));
}

// 8. Comparative evaluation: CoarseWidth vs NominalType (Cand A) vs BoundedLineage (Cand B) vs steelmanned ExactTemplate (Cand C).
// Include two legitimate refactorings: (a) local step renames, and (b) wrapping hash160 in an intermediate composition.
$refactored = $selected;
$refactored[$byId['hash160']]['steps'][0]['id'] = 'firstHash';
$refactored[$byId['hash160']]['steps'][1]['id'] = 'secondHash';
$refactored[$byId['hash160']]['steps'][1]['inputs'][0]['bytes']['step'] = 'firstHash';
$refactored[$byId['hash160']]['outputs'][0]['digest']['step'] = 'secondHash';
$refactored[$byId['public-address']]['steps'][3]['id'] = 'derivedKeyHash';
$refactored[$byId['public-address']]['steps'][4]['inputs'][0]['keyHash']['step'] = 'derivedKeyHash';

$wrappedHash = $selected;
$wrappedHash[] = [
    'id' => 'hash160-wrapper',
    'contract' => 'hash160',
    'steps' => [[
        'id' => 'inner',
        'composition' => 'hash160',
        'inputs' => [['bytes' => ['input' => 'bytes']]],
        'parameters' => [],
    ]],
    'outputs' => [['digest' => ['step' => 'inner', 'output' => 'digest']]],
];
$wrappedHash[$byId['public-address']]['steps'][3]['composition'] = 'hash160-wrapper';
// F1 positive control: legitimate hash160-wrapper passes full reached-subcomposition verification.
$check('f1-catalogue-flow-admits-legitimate-hash160-wrapper', static fn (): bool =>
    BoundedLineageChecker::verifyCatalogueFlow($indexSource($wrappedHash), 'public-address', $p2pkhTargets, 'mainnet', 'p2pkh')->contract === 'public-address');

$admitRaw = static fn (array $source, string $root, array $targets, string $network): array =>
    \M05C2Lab\admitSelected($source, $root, ['targets' => $targets], $network, 'compare', ProbeOriginBuild::WithNodeRecords);

$referencePlans = [
    'hash160' => $admitRaw($selected, 'hash160', [], 'mainnet'),
    'public-address:p2pkh' => $admitRaw($selected, 'public-address', $p2pkhTargets, 'mainnet'),
    'public-address:p2sh-p2wpkh' => $admitRaw($selected, 'public-address', $p2shTargets, 'mainnet'),
    'public-address:p2wpkh' => $admitRaw($selected, 'public-address', $p2wpkhTargets, 'mainnet'),
];

$comparisonCases = [
    'valid-p2pkh' => [$selected, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh', 'public-address:p2pkh'],
    'refactored-step-names-p2pkh' => [$refactored, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh', 'public-address:p2pkh'],
    'wrapped-hash160-p2pkh' => [$wrappedHash, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh', 'public-address:p2pkh'],
    'sha256-sha256-as-hash160' => [$shaSha, 'hash160', [], 'mainnet', 'hash160', null, 'hash160'],
    'ripemd160-only-as-hash160' => [$ripeOnly, 'hash160', [], 'mainnet', 'hash160', null, 'hash160'],
    'admit-node-key-mutation' => [$admitKeyMutation, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh', 'public-address:p2pkh'],
    'p2pkh-role-swap-equal-bytes' => [$p2pkhRoleSwap, 'public-address', $p2pkhTargets, 'equal-byte-fixture', 'public-address', 'p2pkh', 'public-address:p2pkh'],
    'p2sh-direct-keyhash' => [$p2shDirectKeyHash, 'public-address', $p2shTargets, 'mainnet', 'public-address', 'p2sh-p2wpkh', 'public-address:p2sh-p2wpkh'],
    'p2wpkh-scripthash-program' => [$p2wpkhScriptHash, 'public-address', $p2wpkhTargets, 'mainnet', 'public-address', 'p2wpkh', 'public-address:p2wpkh'],
    'unmatched-depth-node' => [$unmatchedDepth, 'public-address', $p2pkhTargets, 'mainnet', 'public-address', 'p2pkh', 'public-address:p2pkh'],
    'unused-extra-branch' => [$extraBranch, 'public-address', $p2wpkhTargets, 'mainnet', 'public-address', 'p2wpkh', 'public-address:p2wpkh'],
];

$outcome = static function (callable $fn): string {
    try {
        $fn();
        return 'ADMIT';
    } catch (SemanticRejected $e) {
        return 'REJECT:' . $e->reason;
    }
};

$matrix = [];
foreach ($comparisonCases as $label => [$src, $root, $targets, $net, $contract, $policy, $templateKey]) {
    $plan = $admitRaw($src, $root, $targets, $net);
    $matrix[$label] = [
        'coarse_width' => $outcome(static fn () => CoarseWidthChecker::verify($plan, $contract)),
        'candidate_a_nominal' => $outcome(static fn () => NominalTypeChecker::verify($plan, $contract)),
        'candidate_b_lineage' => $outcome(static fn () => BoundedLineageChecker::verify($plan, $contract, $policy)),
        'candidate_c_template' => $outcome(static fn () => ExactTemplateChecker::verifyAgainstReference($plan, $referencePlans[$templateKey])),
    ];
}

// Verify key distinguishing observations in the comparison matrix.
$check('coarse-width-misses-role-swap-and-lineage', static fn (): bool =>
    $matrix['p2pkh-role-swap-equal-bytes']['coarse_width'] === 'ADMIT'
    && $matrix['admit-node-key-mutation']['coarse_width'] === 'ADMIT'
    && $matrix['p2sh-direct-keyhash']['coarse_width'] === 'ADMIT');
$check('candidate-a-catches-role-swap-but-misses-reusable-hash160-lineage', static fn (): bool =>
    str_starts_with($matrix['p2pkh-role-swap-equal-bytes']['candidate_a_nominal'], 'REJECT:')
    && $matrix['ripemd160-only-as-hash160']['candidate_a_nominal'] === 'ADMIT'
    && $matrix['admit-node-key-mutation']['candidate_a_nominal'] === 'ADMIT'
    && $matrix['p2sh-direct-keyhash']['candidate_a_nominal'] === 'ADMIT'
    && $matrix['p2wpkh-scripthash-program']['candidate_a_nominal'] === 'ADMIT'
    && $matrix['unmatched-depth-node']['candidate_a_nominal'] === 'ADMIT');
$check('steelmanned-candidate-c-catches-mutations-but-rejects-legitimate-refactorings', static fn (): bool =>
    str_starts_with($matrix['admit-node-key-mutation']['candidate_c_template'], 'REJECT:')
    && str_starts_with($matrix['p2pkh-role-swap-equal-bytes']['candidate_c_template'], 'REJECT:')
    && str_starts_with($matrix['refactored-step-names-p2pkh']['candidate_c_template'], 'REJECT:')
    && str_starts_with($matrix['wrapped-hash160-p2pkh']['candidate_c_template'], 'REJECT:'));
$check('candidate-b-admits-refactored-and-rejects-every-semantic-fault', static fn (): bool =>
    $matrix['valid-p2pkh']['candidate_b_lineage'] === 'ADMIT'
    && $matrix['refactored-step-names-p2pkh']['candidate_b_lineage'] === 'ADMIT'
    && $matrix['wrapped-hash160-p2pkh']['candidate_b_lineage'] === 'ADMIT'
    && str_starts_with($matrix['sha256-sha256-as-hash160']['candidate_b_lineage'], 'REJECT:')
    && str_starts_with($matrix['ripemd160-only-as-hash160']['candidate_b_lineage'], 'REJECT:')
    && str_starts_with($matrix['admit-node-key-mutation']['candidate_b_lineage'], 'REJECT:')
    && str_starts_with($matrix['p2pkh-role-swap-equal-bytes']['candidate_b_lineage'], 'REJECT:')
    && str_starts_with($matrix['p2sh-direct-keyhash']['candidate_b_lineage'], 'REJECT:')
    && str_starts_with($matrix['p2wpkh-scripthash-program']['candidate_b_lineage'], 'REJECT:')
    && str_starts_with($matrix['unmatched-depth-node']['candidate_b_lineage'], 'REJECT:')
    && str_starts_with($matrix['unused-extra-branch']['candidate_b_lineage'], 'REJECT:'));

// 9. Apples-to-apples 6-route setup latency (median/p95) & incremental peak heap measurement
//    matching authoring-lab/address-assembly-cost.php (5-flow address catalogue, 6 routes, 52 nodes,
//    200 samples, thresholds: p95 > 2,000 us or peak > 131,072 B [128 KiB]).
$addressFlowIds = ['hash160', 'public-address', 'p2pkh-address', 'nested-witness-address', 'native-witness-address'];
$addressSource = array_values(array_filter(
    $selected,
    static fn (array $flow): bool => in_array($flow['id'], $addressFlowIds, true)
));
$sixRoutes = [];
foreach (array_slice($cases, 1, 6) as [$root, $targets, $network]) {
    $terminal = $targets[0]['composition'];
    $sixRoutes["$network-$terminal"] = [$root, $targets, $network, $terminalToPolicy[$terminal]];
}

$assembleOnce = static function (bool $withC3, bool $withSubcompositions = false) use ($addressSource, $sixRoutes): array {
    $flows = [];
    foreach ($addressSource as $entryIdx => $entry) {
        \M05C2Lab\indexFlow($flows, \M05C2Lab\selectedFlow($entry, $entryIdx));
    }
    $plans = [];
    if ($withSubcompositions) {
        $routeSpecs = [];
        foreach ($sixRoutes as $key => [$root, $targets, $network, $policy]) {
            $routeSpecs[$key] = [$root, \M05C2Lab\fixtureTargets(['targets' => $targets]), $network, $policy];
        }
        foreach (BoundedLineageChecker::verifyCatalogueRoutes($flows, $routeSpecs) as $key => $entry) {
            $plans[$key] = $entry['plan'];
        }
        return $plans;
    }
    foreach ($sixRoutes as $key => [$root, $targets, $network, $policy]) {
        $resolvedTargets = \M05C2Lab\fixtureTargets(['targets' => $targets]);
        $plan = \M05C2Lab\resolvePlan(
            $flows,
            $root,
            $resolvedTargets,
            $network,
            declaration: \M05C2Lab\identifier($key),
            originBuild: ProbeOriginBuild::WithNodeRecords
        );
        if ($withC3) {
            BoundedLineageChecker::verify($plan, 'public-address', $policy);
        }
        $plans[$key] = $plan;
    }
    return $plans;
};

$assemblePerRoute = static function (bool $withC3) use ($addressSource, $sixRoutes): array {
    $plans = [];
    foreach ($sixRoutes as $key => [$root, $targets, $network, $policy]) {
        $plan = \M05C2Lab\admitSelected(
            $addressSource,
            $root,
            ['targets' => $targets],
            $network,
            $key,
            ProbeOriginBuild::WithNodeRecords
        );
        if ($withC3) {
            BoundedLineageChecker::verify($plan, 'public-address', $policy);
        }
        $plans[$key] = $plan;
    }
    return $plans;
};

$preAdmittedSix = $assembleOnce(false);
$verifyC3Only = static function () use ($preAdmittedSix, $sixRoutes): array {
    $reports = [];
    foreach ($sixRoutes as $key => [$_root, $_targets, $_network, $policy]) {
        $reports[$key] = BoundedLineageChecker::verify($preAdmittedSix[$key], 'public-address', $policy);
    }
    return $reports;
};

$benchModes = [
    'c3_alone' => $verifyC3Only,
    'c2_per_route_only' => static fn (): array => $assemblePerRoute(false),
    'c2_per_route_plus_c3' => static fn (): array => $assemblePerRoute(true),
    'c2_single_read_only' => static fn (): array => $assembleOnce(false),
    'c2_single_read_plus_c3' => static fn (): array => $assembleOnce(true, false),
    'c2_single_read_plus_c3_catalogue' => static fn (): array => $assembleOnce(true, true),
];

$benchSamples = 200;
$benchMemory = [];
$benchTimes = [];
foreach ($benchModes as $mode => $fn) {
    // Warm up caches/oparrays before measuring peak & latency.
    $fn();
    memory_reset_peak_usage();
    $base = memory_get_usage(false);
    $res = $fn();
    $retained = memory_get_usage(false) - $base;
    $peak = memory_get_peak_usage(false) - $base;
    unset($res);
    $benchMemory[$mode] = ['peak_B' => $peak, 'retained_B' => $retained];
    $benchTimes[$mode] = [];
}

$modeNames = array_keys($benchModes);
$modeCount = count($modeNames);
for ($i = 0; $i < $benchSamples; ++$i) {
    $order = $i % 10 < 5 ? $modeNames : array_reverse($modeNames);
    for ($j = 0; $j < $modeCount; ++$j) {
        $mode = $order[($i + $j) % $modeCount];
        $start = hrtime(true);
        $res = $benchModes[$mode]();
        $elapsed = hrtime(true) - $start;
        unset($res);
        $benchTimes[$mode][] = $elapsed;
    }
}

$budgetSummary = [];
foreach ($benchTimes as $mode => $samples) {
    sort($samples);
    $p95Ns = $samples[189];
    $peakB = $benchMemory[$mode]['peak_B'];
    $crossings = [];
    if ($p95Ns > 2_000_000) {
        $crossings[] = 'p95';
    }
    if ($peakB > 131_072) {
        $crossings[] = 'peak';
    }
    $budgetSummary[$mode] = [
        'median_us' => round(($samples[99] + $samples[100]) / 2000.0, 2),
        'p95_us' => round($p95Ns / 1000.0, 2),
        'peak_B' => $peakB,
        'retained_B' => $benchMemory[$mode]['retained_B'],
        'crossings_2ms_128KiB' => $crossings,
    ];
}

echo json_encode([
    'php' => PHP_VERSION,
    'probe' => 'c3-area1-semantic-lineage',
    'checks_passed' => count($c3Checks),
    'passed' => $c3Checks,
    'comparison_matrix' => $matrix,
    'six_route_budget_5_flow_catalogue' => $budgetSummary,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
