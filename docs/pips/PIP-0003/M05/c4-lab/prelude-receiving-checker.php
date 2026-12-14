<?php
declare(strict_types=1);

namespace M05C4Entry;

use M05C2Lab\{ProbeOutputOrigin, ProbeRootInput};
use M05C3Lab\{ImmutableNetworkDefinition as Network, BoundedLineageChecker, SemanticFact, SemanticRejected};
use function M05C2Lab\{fixtureTargets, identifier, indexFlow, keyedTargetStep, mapFields, selectedFlow, selectedLinks};
use function M05C3Lab\semanticCatalogue;

require_once __DIR__ . '/../c3-lab/semantic-checker.php';

// Offline extension. The driver loads the C2 probe prerequisites once.
// A composition reference here binds an already checked entry/body. The
// receiving -> public entry edge represents the assembly's derive-public-address.
const ROOTS = [
    'public-address-entry' => ['raw-public-request', 'public-address-result'],
    'receiving-address' => ['admitted-receiving-request', 'receiving-address-result'],
    'receiving-address-entry' => ['raw-receiving-request', 'receiving-address-result'],
];

const CAPABILITIES = [
    'raw-public-request-admission' => [['request' => 'raw-public-request'], 'request', 'admitted-public-request'],
    'raw-receiving-request-admission' => [['request' => 'raw-receiving-request'], 'request', 'admitted-receiving-request'],
    'account-key-selection' => [['request' => 'admitted-receiving-request'], 'key', 'selected-account-key'],
    'receiving-public-request' => [
        ['request' => 'admitted-receiving-request', 'key' => 'selected-account-key'], 'generic', 'raw-public-request',
    ],
    'select-and-prepare' => [['request' => 'admitted-receiving-request'], 'generic', 'raw-public-request'],
    'receiving-address-result' => [
        ['request' => 'admitted-receiving-request', 'generic' => 'public-address-result'], 'result', 'receiving-address-result',
    ],
];

function step(string $id, string $target, array $inputs, string $kind = 'capability'): array
{
    return ['id' => $id, $kind => $target, 'inputs' => $inputs, 'parameters' => []];
}

function flow(string $id, array $steps, string $last): array
{
    return ['id' => $id, 'contract' => $id, 'steps' => $steps,
        'outputs' => [['result' => ['step' => $last, 'output' => 'result']]]];
}

function entry(string $domain): array
{
    return flow("$domain-address-entry", [
        step('prelude', "raw-$domain-request-admission", [['request' => ['input' => 'request']]]),
        step('body', "$domain-address", [['request' => ['step' => 'prelude', 'output' => 'request']]], 'composition'),
    ], 'body');
}

function receiving(bool $split): array
{
    $request = ['request' => ['input' => 'request']];
    $steps = $split ? [
        step('select', 'account-key-selection', [$request]),
        step('request', 'receiving-public-request', [$request, ['key' => ['step' => 'select', 'output' => 'key']]]),
    ] : [step('request', 'select-and-prepare', [$request])];
    $steps[] = step('generic', 'public-address-entry', [['request' => ['step' => 'request', 'output' => 'generic']]], 'composition');
    $steps[] = step('result', 'receiving-address-result', [$request, ['generic' => ['step' => 'generic', 'output' => 'result']]]);
    return flow('receiving-address', $steps, 'result');
}

// Each source is resolved once into the same plan inspected and run by the driver.
// Extra roots exist only in the isolated multi-input adversarial harness.
function links(array $bindings, array $inputs, array $outputs, array &$unused): array
{
    $resolved = [];
    foreach ($bindings as ['port' => $port, 'source' => $source]) {
        if (isset($resolved[$port])) {
            throw new SemanticRejected('duplicate-port');
        }
        $resolved[$port] = match ($source[0]) {
            'input' => $inputs[$source[1]] ?? throw new SemanticRejected('unknown-input'),
            'output' => $outputs[$source[1]][$source[2]] ?? throw new SemanticRejected('unknown-output'),
            default => throw new SemanticRejected('unsupported-source'),
        };
        if ($source[0] === 'output') {
            unset($unused[$source[1]]);
        }
    }
    return $resolved;
}

// Only admitted public bodies (verified by C3) and previously checked C4
// compositions can supply call signatures. There is no author type assertion.
function signature(array $step, array $calls): array
{
    $target = $step['target'];
    if ($step['kind'] === 'composition') {
        return $calls[$target] ?? throw new SemanticRejected('unbound-call');
    }
    if ($step['kind'] !== 'capability') {
        throw new SemanticRejected('invalid-kind');
    }
    if ($target === 'extended-public-key-admission') {
        $spec = semanticCatalogue()['capabilities'][$target];
        return [['request' => array_key_first($spec['inputs']['request'])], 'node', $spec['outputs']['node']];
    }
    return CAPABILITIES[$target] ?? throw new SemanticRejected('unknown-capability');
}

/** Return a normalized plan or reject a type, origin, shape or scope violation. */
function verifyFlow(array $source, array $calls, array $extraRoots = []): array
{
    mapFields($source, ['id', 'contract', 'steps', 'outputs']);
    $id = identifier($source['id']);
    if (!isset(ROOTS[$id]) || $source['contract'] !== $id || !is_array($source['steps'])
        || !array_is_list($source['steps']) || !$source['steps']) {
        throw new SemanticRejected('invalid-entry');
    }
    [$input, $export] = ROOTS[$id];
    $root = new ProbeRootInput('request');
    $inputs = ['request' => new SemanticFact($input, $root, requestOrigin: $root)] + $extraRoots;
    $steps = $outputs = $unused = [];
    foreach ($source['steps'] as $i => $row) {
        $step = keyedTargetStep($row, selectedLinks(...), $id, $i);
        $name = $step['id'];
        if (isset($outputs[$name])) {
            throw new SemanticRejected('duplicate-step');
        }
        [$ports, $port, $type] = signature($step, $calls);
        $args = links($step['inputs'], $inputs, $outputs, $unused);
        if ($step['parameters'] || count($args) !== count($ports)) {
            throw new SemanticRejected('port-coverage');
        }
        foreach ($ports as $key => $expected) {
            if (!isset($args[$key]) || $args[$key]->type !== $expected) {
                throw new SemanticRejected("expected-$expected");
            }
            if ($args[$key]->requestOrigin !== $args['request']->requestOrigin) {
                throw new SemanticRejected('foreign-request');
            }
        }
        // Even a locally admitted generic request cannot replace the bound entry.
        if ($id !== 'public-address-entry' && $step['target'] === 'public-address') {
            throw new SemanticRejected('generic-entry-required');
        }
        $outputs[$name][$port] = new SemanticFact($type, new ProbeOutputOrigin([$id, $name], $port),
            requestOrigin: $args['request']->requestOrigin);
        $unused[$name] = true;
        $steps[] = $step + ['output' => $port];
    }
    $bindings = selectedLinks($source['outputs'], $id, 'outputs');
    $result = links($bindings, $inputs, $outputs, $unused);
    if (count($result) !== 1 || !isset($result['result']) || $result['result']->type !== $export
        || $result['result']->requestOrigin !== $root || $bindings[0]['source'][0] !== 'output') {
        throw new SemanticRejected('invalid-export');
    }
    if ($unused) {
        throw new SemanticRejected('unused-step');
    }
    return ['steps' => $steps, 'outputs' => $bindings];
}

function publicPlans(array $source, array $routes): array
{
    $flows = $specs = $plans = [];
    foreach ($source as $i => $row) {
        indexFlow($flows, selectedFlow($row, $i));
    }
    foreach ($routes as [$root, $targets, $network, $policy]) {
        $specs["$network/$policy"] = [$root, fixtureTargets(['targets' => $targets]), $network, $policy];
    }
    foreach (BoundedLineageChecker::verifyCatalogueRoutes($flows, $specs) as $key => $checked) {
        if ($checked['report']->contract !== 'public-address') {
            throw new SemanticRejected('wrong-body');
        }
        $plans[$key] = $checked['plan'];
    }
    if (count($routes) !== 6 || count($plans) !== 6) {
        throw new SemanticRejected('route-coverage');
    }
    return $plans;
}

// Fixed, dependency-ordered lab assembly. The same two bridges can instead
// belong to assembly (absent from authored sources, still inspected and checked).
function assemble(array $source, array $routes, array $catalogue, array $assembly): array
{
    $plans = publicPlans($source, $routes);
    $body = semanticCatalogue()['contracts']['public-address'];
    $calls = ['public-address' => [$body['inputs'], 'result', $body['outputs']['result']]];
    $flows = [];
    foreach (array_merge($catalogue, $assembly) as $row) {
        indexFlow($flows, $row);
    }
    if (count($flows) !== count(ROOTS)) {
        throw new SemanticRejected('entry-coverage');
    }
    $entries = [];
    foreach (ROOTS as $id => [$input, $output]) {
        $entries[$id] = verifyFlow($flows[$id] ?? throw new SemanticRejected('missing-entry'), $calls);
        $calls[$id] = [['request' => $input], 'result', $output];
    }
    return compact('plans', 'entries');
}

// Runtime doubles. DomainException messages stand for failure categories.
// No provisioning, provider work or cryptographic correctness is simulated.

function coordinate(mixed $value): int
{
    if (!is_int($value) || $value < 0 || $value > 2147483647) {
        throw new \DomainException('PATH_BOUNDS');
    }
    return $value;
}

final class Runtime
{
    public array $trace = [];
    public array $lookups = [];
    public array $genericInputs = [];

    public function __construct(
        private readonly array $checked,
        private readonly array $networks,
        private readonly array $rows,
        private readonly array $resultFault = [],
        private readonly bool $providerDown = false,
    ) {}

    public function receive(mixed $network, mixed $account, mixed $index, mixed $policy): array
    {
        return $this->run('receiving-address-entry', compact('network', 'account', 'index', 'policy'));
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

    private function admit(array $raw, bool $public): array
    {
        $network = $this->definition($raw['network']);
        if ($public) {
            $path = $raw['path'];
            if (!is_array($path) || !$path || count($path) > 255 || !array_is_list($path)) {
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
        foreach ($this->rows as [$selector, $text]) {
            if ($tuple === $selector) {
                return $text;
            }
        }
        throw new \DomainException('MISSING_ACCOUNT_MAPPING');
    }

    private function select(array $r): string
    {
        return $this->keyFor($r['network'], $r['policy'], $r['account']);
    }

    private function prepare(array $r, string $key): array
    {
        return ['network' => $r['network'], 'policy' => $r['policy'], 'key' => $key, 'path' => [0, $r['index']]];
    }

    private function body(array $r): array
    {
        $network = $r['network']->identifier;
        $policy = $r['policy'];
        if (!isset($this->checked['plans']["$network/$policy"])) {
            throw new \DomainException('UNSUPPORTED_INTENT');
        }
        $this->trace[] = 'extended-public-key-admission';
        if ($this->providerDown) {
            throw new \DomainException('PROVIDER_FAILURE');
        }
        if ($r['key'] !== 'fixture-key') {
            throw new \DomainException('MALFORMED_INPUT');
        }
        return $this->afterAdmission('fixture-node', $network, $policy, $r['path']);
    }

    private function afterAdmission(string $node, string $network, string $policy, array $path): array
    {
        if ($node !== 'fixture-node') {
            throw new \LogicException('invalid fixture');
        }
        $this->trace[] = 'public-address-result';
        return $this->resultFault + compact('network', 'policy') + [
            'relativePath' => $path, 'address' => 'fixture-' . implode('-', $path),
        ];
    }

    // Negative control only. Same lookup and result checks, but pretend the
    // row also retained a node admitted while the provider was healthy.
    public function shortcut(array $raw): array
    {
        $r = $this->admit($raw, false);
        $generic = $this->prepare($r, $this->select($r));
        return $this->finish($r, $this->afterAdmission('fixture-node', $generic['network']->identifier,
            $generic['policy'], $generic['path']));
    }

    private function finish(array $r, array $generic): array
    {
        if ($generic['network'] !== $r['network']->identifier || $generic['policy'] !== $r['policy']
            || $generic['relativePath'] !== [0, $r['index']]) {
            // Provisional C6 category for an owned invariant violation.
            throw new \DomainException('INTERNAL_FAILURE');
        }
        return ['address' => $generic['address'], 'network' => $generic['network'], 'policy' => $r['policy'],
            'account' => $r['account'], 'branch' => 0, 'index' => $r['index']];
    }

    /** Execute a checked fixture entry, returning a complete result or throwing at first failure. */
    public function run(string $id, array $request): array
    {
        if ($id === 'public-address') {
            return $this->body($request);
        }
        if ($id === 'public-address-entry') {
            $this->genericInputs[] = $request;
        }
        $plan = $this->checked['entries'][$id];
        $outputs = $unused = [];
        $inputs = compact('request');
        foreach ($plan['steps'] as $step) {
            $args = links($step['inputs'], $inputs, $outputs, $unused);
            $r = $args['request'];
            $target = $step['target'];
            $this->trace[] = $target;
            $outputs[$step['id']][$step['output']] = match ($target) {
                'raw-receiving-request-admission' => $this->admit($r, false),
                'raw-public-request-admission' => $this->admit($r, true),
                'account-key-selection' => $this->select($r),
                'receiving-public-request' => $this->prepare($r, $args['key']),
                'select-and-prepare' => $this->prepare($r, $this->select($r)),
                'receiving-address-result' => $this->finish($r, $args['generic']),
                default => $this->run($target, $r),
            };
        }
        return links($plan['outputs'], $inputs, $outputs, $unused)['result'];
    }
}
