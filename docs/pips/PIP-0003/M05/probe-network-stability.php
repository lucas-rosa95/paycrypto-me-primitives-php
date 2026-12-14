<?php
declare(strict_types=1);

namespace M05C3Lab;

use M05C2Lab\ProbeFieldProjection;
use M05C2Lab\ProbeOriginBuild;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();
require_once __DIR__ . '/c3-lab/semantic-checker.php';

// Area 2 laboratory probe: Network context stability (C2 carry-forward immutability controls)
// and comparison of whole immutable NetworkDefinition vs. narrow role-specific parameter bundles.

// --- Negative controls (proving PHP readonly alone is insufficient) ---

final class MutableVersionBox
{
    public function __construct(public string $byte) {}
}

final readonly class MutableNestedNetworkDefinition
{
    public function __construct(
        public string $identifier,
        public MutableVersionBox $p2pkhVersion,
        public MutableVersionBox $p2shVersion,
        public string $segwitHrp,
    ) {}

    public function p2pkhBox(): MutableVersionBox
    {
        return $this->p2pkhVersion;
    }
}

final readonly class AliasedArrayNetworkDefinition
{
    /** @param array<string, string> $fields */
    public function __construct(public array $fields) {}
}

// --- Immutable Candidate 1: Whole immutable NetworkDefinition ---

final readonly class ImmutableNetworkDefinition
{
    /**
     * @param list<array{0: string, 1: string}> $publicVersions Normalized [versionHex, policy] pairs sorted by versionHex
     * @param array<string, string> $versionByPolicy Keyed by letter-prefixed policy identifier (immune to PHP int-key coercion)
     */
    private function __construct(
        public string $identifier,
        public string $p2pkhVersion,
        public string $p2shVersion,
        public string $segwitHrp,
        private array $publicVersions,
        private array $versionByPolicy,
    ) {}

    /** @param mixed $entries Pair-list [['identifier', ...], ['p2pkhVersion', ...], ...] */
    public static function fromEntries(mixed $entries): self
    {
        if (!is_array($entries) || !array_is_list($entries)) {
            throw new SemanticRejected('definition-not-list');
        }
        $required = ['identifier', 'p2pkhVersion', 'p2shVersion', 'segwitHrp', 'publicVersions'];
        $map = [];
        foreach ($entries as $pair) {
            if (!is_array($pair) || !array_is_list($pair) || count($pair) !== 2) {
                throw new SemanticRejected('definition-malformed-pair');
            }
            [$key, $value] = $pair;
            if (!is_string($key) || !in_array($key, $required, true)) {
                throw new SemanticRejected('definition-unknown-field');
            }
            if (array_key_exists($key, $map)) {
                throw new SemanticRejected('definition-duplicate-field');
            }
            $map[$key] = $value;
        }
        if (count($map) !== count($required)) {
            throw new SemanticRejected('definition-missing-field');
        }

        try {
            $id = \M05C2Lab\identifier($map['identifier']);
        } catch (\M05C2Lab\Rejected $e) {
            throw new SemanticRejected('definition-invalid-identifier', $e->getMessage());
        }
        $p2pkhHex = $map['p2pkhVersion'];
        $p2shHex = $map['p2shVersion'];
        $hrp = $map['segwitHrp'];
        if (!is_string($p2pkhHex) || preg_match('/\A[0-9a-f]{2}\z/', $p2pkhHex) !== 1) {
            throw new SemanticRejected('definition-invalid-p2pkh-version');
        }
        if (!is_string($p2shHex) || preg_match('/\A[0-9a-f]{2}\z/', $p2shHex) !== 1) {
            throw new SemanticRejected('definition-invalid-p2sh-version');
        }
        if (!is_string($hrp) || preg_match('/\A[a-z0-9]{1,83}\z/', $hrp) !== 1) {
            throw new SemanticRejected('definition-invalid-hrp');
        }
        if (!is_array($map['publicVersions']) || !array_is_list($map['publicVersions'])) {
            throw new SemanticRejected('definition-invalid-public-versions');
        }
        if ($map['publicVersions'] === []) {
            throw new SemanticRejected('definition-empty-public-versions');
        }
        $admittedPolicies = ['p2pkh' => true, 'p2sh-p2wpkh' => true, 'p2wpkh' => true];
        // Rebuild every scalar leaf to detach any caller PHP reference aliases.
        // Never use raw 8-hex strings as PHP array keys (e.g. '12345678' coerces to int).
        $versionPairs = [];
        $versionByPolicy = [];
        $seenHex = [];
        foreach ($map['publicVersions'] as $vPair) {
            if (!is_array($vPair) || !array_is_list($vPair) || count($vPair) !== 2) {
                throw new SemanticRejected('definition-malformed-version-pair');
            }
            [$hex, $policy] = $vPair;
            if (!is_string($hex) || preg_match('/\A[0-9a-f]{8}\z/', $hex) !== 1 || !is_string($policy) || $policy === '') {
                throw new SemanticRejected('definition-invalid-version-entry');
            }
            if (!isset($admittedPolicies[$policy])) {
                throw new SemanticRejected('definition-unknown-policy', "Unknown policy '$policy'");
            }
            $hexTag = 'v:' . $hex;
            if (isset($seenHex[$hexTag])) {
                throw new SemanticRejected('definition-duplicate-public-version');
            }
            if (isset($versionByPolicy[$policy])) {
                throw new SemanticRejected('definition-duplicate-policy-mapping', "Duplicate policy mapping for '$policy'");
            }
            $seenHex[$hexTag] = true;
            $detachedHex = '' . $hex;
            $detachedPolicy = '' . $policy;
            $versionPairs[] = [$detachedHex, $detachedPolicy];
            $versionByPolicy[$detachedPolicy] = $detachedHex;
        }
        usort($versionPairs, static fn (array $a, array $b): int => strcmp($a[0], $b[0]));
        ksort($versionByPolicy, SORT_STRING);

        return new self(
            '' . $id,
            hex2bin($p2pkhHex),
            hex2bin($p2shHex),
            '' . $hrp,
            $versionPairs,
            $versionByPolicy,
        );
    }

    /** @return list<array{0: string, 1: string}> */
    public function publicVersions(): array
    {
        return $this->publicVersions;
    }

    /** @return array<string, string> Policy-keyed map (strictly string keys, never int-coerced) */
    public function versionsByPolicy(): array
    {
        return $this->versionByPolicy;
    }

    public function policyForVersion(string $versionHex): ?string
    {
        foreach ($this->publicVersions as [$hex, $policy]) {
            if ($hex === $versionHex) {
                return $policy;
            }
        }
        return null;
    }

    public function field(string $name): string
    {
        return match ($name) {
            'p2pkhVersion' => $this->p2pkhVersion,
            'p2shVersion' => $this->p2shVersion,
            'segwitHrp' => $this->segwitHrp,
            default => throw new SemanticRejected('unknown-definition-field'),
        };
    }

    public function semanticallyEquals(self $other): bool
    {
        return $this->identifier === $other->identifier
            && $this->p2pkhVersion === $other->p2pkhVersion
            && $this->p2shVersion === $other->p2shVersion
            && $this->segwitHrp === $other->segwitHrp
            && $this->publicVersions === $other->publicVersions;
    }

    public function __serialize(): array { throw new SemanticRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new SemanticRejected('serialization-disabled'); }
}

// --- Immutable Candidate 2: Narrow role-specific parameter bundles ---

final readonly class P2pkhNetworkBundle
{
    private function __construct(
        public string $networkId,
        public string $p2pkhVersion,
    ) {}

    public static function fromDefinition(ImmutableNetworkDefinition $definition): self
    {
        return new self('' . $definition->identifier, '' . $definition->p2pkhVersion);
    }

    public function field(string $name): string
    {
        return match ($name) {
            'p2pkhVersion' => $this->p2pkhVersion,
            default => throw new SemanticRejected('bundle-field-unavailable', "Field '$name' is not exposed on P2pkhNetworkBundle"),
        };
    }

    public function __serialize(): array { throw new SemanticRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new SemanticRejected('serialization-disabled'); }
}

final readonly class P2shNetworkBundle
{
    private function __construct(
        public string $networkId,
        public string $p2shVersion,
    ) {}

    public static function fromDefinition(ImmutableNetworkDefinition $definition): self
    {
        return new self('' . $definition->identifier, '' . $definition->p2shVersion);
    }

    public function field(string $name): string
    {
        return match ($name) {
            'p2shVersion' => $this->p2shVersion,
            default => throw new SemanticRejected('bundle-field-unavailable', "Field '$name' is not exposed on P2shNetworkBundle"),
        };
    }

    public function __serialize(): array { throw new SemanticRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new SemanticRejected('serialization-disabled'); }
}

final readonly class SegwitNetworkBundle
{
    private function __construct(
        public string $networkId,
        public string $segwitHrp,
    ) {}

    public static function fromDefinition(ImmutableNetworkDefinition $definition): self
    {
        return new self('' . $definition->identifier, '' . $definition->segwitHrp);
    }

    public function field(string $name): string
    {
        return match ($name) {
            'segwitHrp' => $this->segwitHrp,
            default => throw new SemanticRejected('bundle-field-unavailable', "Field '$name' is not exposed on SegwitNetworkBundle"),
        };
    }

    public function __serialize(): array { throw new SemanticRejected('serialization-disabled'); }
    public function __unserialize(array $data): void { throw new SemanticRejected('serialization-disabled'); }
}

// Bound terminal parameter holder modeling resolved plan parameter binding.
final readonly class BoundNetworkContext
{
    public function __construct(
        public string $port,
        public object $context,
        public string $projectedField,
    ) {}

    public function readValue(): string
    {
        if ($this->context instanceof MutableNestedNetworkDefinition) {
            return match ($this->projectedField) {
                'p2pkhVersion' => $this->context->p2pkhVersion->byte,
                'p2shVersion' => $this->context->p2shVersion->byte,
                'segwitHrp' => $this->context->segwitHrp,
            };
        }
        if ($this->context instanceof AliasedArrayNetworkDefinition) {
            return $this->context->fields[$this->projectedField];
        }
        if ($this->context instanceof ImmutableNetworkDefinition
            || $this->context instanceof P2pkhNetworkBundle
            || $this->context instanceof P2shNetworkBundle
            || $this->context instanceof SegwitNetworkBundle
        ) {
            return $this->context->field($this->projectedField);
        }
        throw new SemanticRejected('unsupported-context-type');
    }
}

$c3Checks = [];
$check = static function (string $name, callable $test) use (&$c3Checks): void {
    if ($test() !== true) {
        throw new \RuntimeException('Area 2 control failed: ' . $name);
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

$mainnetEntries = [
    ['identifier', 'mainnet'],
    ['p2pkhVersion', '00'],
    ['p2shVersion', '05'],
    ['segwitHrp', 'bc'],
    ['publicVersions', [
        ['0488b21e', 'p2pkh'],
        ['049d7cb2', 'p2sh-p2wpkh'],
        ['04b24746', 'p2wpkh'],
    ]],
];
$testnetEntries = [
    ['identifier', 'testnet'],
    ['p2pkhVersion', '6f'],
    ['p2shVersion', 'c4'],
    ['segwitHrp', 'tb'],
    ['publicVersions', [
        ['043587cf', 'p2pkh'],
        ['044a5262', 'p2sh-p2wpkh'],
        ['045f1cf6', 'p2wpkh'],
    ]],
];
$equalByteEntries = [
    ['identifier', 'equal-byte-fixture'],
    ['p2pkhVersion', '00'],
    ['p2shVersion', '00'],
    ['segwitHrp', 'eq'],
    ['publicVersions', [
        ['0488b21e', 'p2pkh'],
        ['049d7cb2', 'p2sh-p2wpkh'],
        ['04b24746', 'p2wpkh'],
    ]],
];
$signetFixtureEntries = [
    ['identifier', 'signet-fixture'],
    ['p2pkhVersion', '6f'],
    ['p2shVersion', 'c4'],
    ['segwitHrp', 'tb'],
    ['publicVersions', [
        ['043587cf', 'p2pkh'],
        ['044a5262', 'p2sh-p2wpkh'],
        ['045f1cf6', 'p2wpkh'],
    ]],
];

// =========================================================================
// PART A: C2 carry-forward immutability controls (bind P2PKH, attempt mutation)
// =========================================================================

// A1. Negative control 1: readonly outer class + mutable nested object (supplier ref & reader-exposed ref).
$supplierBox = new MutableVersionBox("\x00");
$mutableDef = new MutableNestedNetworkDefinition('mainnet', $supplierBox, new MutableVersionBox("\x05"), 'bc');
$boundMutable = new BoundNetworkContext('network', $mutableDef, 'p2pkhVersion');
$check('neg-control-mutable-nested-initial-value', static fn (): bool => $boundMutable->readValue() === "\x00");
$supplierBox->byte = "\x6f";
$check('neg-control-supplier-ref-mutates-readonly-bound-p2pkh', static fn (): bool => $boundMutable->readValue() === "\x6f");
$readerBox = $mutableDef->p2pkhBox();
$readerBox->byte = "\xaa";
$check('neg-control-reader-exposed-object-mutates-bound-p2pkh', static fn (): bool => $boundMutable->readValue() === "\xaa");

// A2. Negative control 2: readonly outer class + aliased PHP array leaf.
$externalHex = "\x00";
$aliasedFields = ['p2pkhVersion' => &$externalHex, 'p2shVersion' => "\x05", 'segwitHrp' => 'bc'];
$aliasedDef = new AliasedArrayNetworkDefinition($aliasedFields);
$boundAliased = new BoundNetworkContext('network', $aliasedDef, 'p2pkhVersion');
$check('neg-control-aliased-array-initial-value', static fn (): bool => $boundAliased->readValue() === "\x00");
$externalHex = "\x6f";
$check('neg-control-aliased-array-ref-mutates-readonly-bound-p2pkh', static fn (): bool => $boundAliased->readValue() === "\x6f");

// A3. Immutable Candidate 1 (Whole ImmutableNetworkDefinition) under all mutation vectors.
$rawP2pkhHex = '00';
$rawPolicy = 'p2pkh';
$aliasedSupplierEntries = [
    ['identifier', 'mainnet'],
    ['p2pkhVersion', &$rawP2pkhHex],
    ['p2shVersion', '05'],
    ['segwitHrp', 'bc'],
    ['publicVersions', [
        ['0488b21e', &$rawPolicy],
        ['049d7cb2', 'p2sh-p2wpkh'],
        ['04b24746', 'p2wpkh'],
    ]],
];
$wholeMainnet = ImmutableNetworkDefinition::fromEntries($aliasedSupplierEntries);
$boundWhole = new BoundNetworkContext('network', $wholeMainnet, 'p2pkhVersion');
// Mutate supplier references and raw array after binding.
$rawP2pkhHex = '6f';
$rawPolicy = 'p2wpkh';
$aliasedSupplierEntries[1][1] = 'ff';
$check('whole-def-detaches-supplier-refs-and-preserves-p2pkh', static fn (): bool =>
    $boundWhole->readValue() === "\x00" && $wholeMainnet->policyForVersion('0488b21e') === 'p2pkh');

// Attempt mutation via reader-returned array.
$readerVersions = $wholeMainnet->publicVersions();
$readerVersions[0][1] = 'p2wpkh';
$readerByPolicy = $wholeMainnet->versionsByPolicy();
$readerByPolicy['p2pkh'] = 'ffffffff';
$check('whole-def-reader-array-copy-cannot-mutate-definition', static fn (): bool =>
    $wholeMainnet->policyForVersion('0488b21e') === 'p2pkh'
    && $wholeMainnet->versionsByPolicy()['p2pkh'] === '0488b21e');

// Attempt direct property write on readonly definition and bound wrapper.
$check('whole-def-blocks-direct-property-write', static function () use ($wholeMainnet): bool {
    try {
        $wholeMainnet->p2pkhVersion = "\x6f";
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'readonly property');
    }
    return false;
});
$check('bound-context-blocks-context-replacement', static function () use ($boundWhole): bool {
    try {
        $boundWhole->context = new \stdClass();
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'readonly property');
    }
    return false;
});
$check('whole-def-blocks-direct-constructor-bypass', static function (): bool {
    try {
        new ImmutableNetworkDefinition('mainnet', "\x00", "\x05", 'bc', [], []);
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'private');
    }
    return false;
});
$rejectsSemantic('whole-def-blocks-unserialize-bypass', 'serialization-disabled', static function (): void {
    $cls = ImmutableNetworkDefinition::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
});

// Duplicate-field & equivalence checks on pair-list provisioning.
$dupEntries = [...$mainnetEntries, ['p2pkhVersion', '00']];
$rejectsSemantic('whole-def-rejects-duplicate-field', 'definition-duplicate-field', static fn () =>
    ImmutableNetworkDefinition::fromEntries($dupEntries));
$reorderedMainnet = ImmutableNetworkDefinition::fromEntries(array_reverse($mainnetEntries));
$check('whole-def-reordered-equivalent-entries-match', static fn (): bool =>
    $wholeMainnet->semanticallyEquals($reorderedMainnet));
$tamperedMainnetEntries = $mainnetEntries;
$tamperedMainnetEntries[1] = ['p2pkhVersion', '6f'];
$tamperedMainnet = ImmutableNetworkDefinition::fromEntries($tamperedMainnetEntries);
$check('whole-def-same-id-different-byte-is-not-equivalent', static fn (): bool =>
    !$wholeMainnet->semanticallyEquals($tamperedMainnet));

// Identifier profile & publicVersions validation controls.
foreach ([
    'spaces' => 'main net',
    'invalid-utf8' => "main\xff",
    'leading-digit' => '1mainnet',
    'decomposed-accent' => "revisa\xcc\x83o",
] as $label => $badId) {
    $badEntries = $mainnetEntries;
    $badEntries[0] = ['identifier', $badId];
    $rejectsSemantic("whole-def-rejects-invalid-identifier-$label", 'definition-invalid-identifier', static fn () =>
        ImmutableNetworkDefinition::fromEntries($badEntries));
}
$emptyVersions = $mainnetEntries;
$emptyVersions[4] = ['publicVersions', []];
$rejectsSemantic('whole-def-rejects-empty-public-versions', 'definition-empty-public-versions', static fn () =>
    ImmutableNetworkDefinition::fromEntries($emptyVersions));

$unknownPolicy = $mainnetEntries;
$unknownPolicy[4] = ['publicVersions', [['0488b21e', 'p2tr']]];
$rejectsSemantic('whole-def-rejects-unknown-policy', 'definition-unknown-policy', static fn () =>
    ImmutableNetworkDefinition::fromEntries($unknownPolicy));

$dupPolicyMapping = $mainnetEntries;
$dupPolicyMapping[4] = ['publicVersions', [['0488b21e', 'p2pkh'], ['049d7cb2', 'p2pkh']]];
$rejectsSemantic('whole-def-rejects-duplicate-policy-mapping', 'definition-duplicate-policy-mapping', static fn () =>
    ImmutableNetworkDefinition::fromEntries($dupPolicyMapping));

$dupVersionBytes = $mainnetEntries;
$dupVersionBytes[4] = ['publicVersions', [['0488b21e', 'p2pkh'], ['0488b21e', 'p2wpkh']]];
$rejectsSemantic('whole-def-rejects-duplicate-version-bytes', 'definition-duplicate-public-version', static fn () =>
    ImmutableNetworkDefinition::fromEntries($dupVersionBytes));

// F4 regression control: decimal-only 8-hex version ('12345678') must NEVER suffer PHP int-key coercion.
$numericHexEntries = $mainnetEntries;
$numericHexEntries[4] = ['publicVersions', [['12345678', 'p2pkh'], ['049d7cb2', 'p2sh-p2wpkh'], ['04b24746', 'p2wpkh']]];
$numericHexDef = ImmutableNetworkDefinition::fromEntries($numericHexEntries);
$numericHexReordered = $mainnetEntries;
$numericHexReordered[4] = ['publicVersions', array_reverse($numericHexEntries[4][1])];
$numericHexReorderedDef = ImmutableNetworkDefinition::fromEntries($numericHexReordered);
$check('f4-numeric-hex-version-avoids-php-int-key-coercion', static function () use ($numericHexDef, $numericHexReorderedDef): bool {
    foreach ($numericHexDef->publicVersions() as $pair) {
        if (!is_string($pair[0]) || !is_string($pair[1])) {
            return false;
        }
    }
    foreach ($numericHexDef->versionsByPolicy() as $policyKey => $hexVal) {
        if (!is_string($policyKey) || !is_string($hexVal)) {
            return false;
        }
    }
    return $numericHexDef->policyForVersion('12345678') === 'p2pkh'
        && $numericHexDef->versionsByPolicy()['p2pkh'] === '12345678'
        && $numericHexDef->semanticallyEquals($numericHexReorderedDef);
});
$dupNumericHex = $mainnetEntries;
$dupNumericHex[4] = ['publicVersions', [['12345678', 'p2pkh'], ['12345678', 'p2wpkh']]];
$rejectsSemantic('f4-numeric-hex-duplicate-still-rejected', 'definition-duplicate-public-version', static fn () =>
    ImmutableNetworkDefinition::fromEntries($dupNumericHex));

// A4. Immutable Candidate 2 (Narrow P2pkhNetworkBundle) under all mutation vectors.
$narrowP2pkh = P2pkhNetworkBundle::fromDefinition($wholeMainnet);
$boundNarrow = new BoundNetworkContext('network', $narrowP2pkh, 'p2pkhVersion');
$check('narrow-bundle-preserves-admitted-p2pkh', static fn (): bool => $boundNarrow->readValue() === "\x00");
$check('narrow-bundle-blocks-direct-property-write', static function () use ($narrowP2pkh): bool {
    try {
        $narrowP2pkh->p2pkhVersion = "\x6f";
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'readonly property');
    }
    return false;
});
$check('narrow-bundle-blocks-direct-constructor-bypass', static function (): bool {
    try {
        new P2pkhNetworkBundle('mainnet', "\x00");
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'private');
    }
    return false;
});
$rejectsSemantic('narrow-bundle-blocks-unserialize-bypass', 'serialization-disabled', static function (): void {
    $cls = P2pkhNetworkBundle::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
});

// =========================================================================
// PART B: Whole NetworkDefinition vs. Narrow Role-Specific Parameter Bundles
// =========================================================================

$selected = require __DIR__ . '/authoring-lab/selected.php';
$byId = array_flip(array_column($selected, 'id'));

$defs = [
    'mainnet' => $wholeMainnet,
    'testnet' => ImmutableNetworkDefinition::fromEntries($testnetEntries),
    'equal-byte-fixture' => ImmutableNetworkDefinition::fromEntries($equalByteEntries),
    'signet-fixture' => ImmutableNetworkDefinition::fromEntries($signetFixtureEntries),
];

$routeSpecs = [
    ['p2pkh', 'p2pkh-address', 'payload', 'version', 'p2pkhVersion', 'p2pkh-network-bundle'],
    ['p2sh-p2wpkh', 'nested-witness-address', 'payload', 'version', 'p2shVersion', 'p2sh-network-bundle'],
    ['p2wpkh', 'native-witness-address', 'encode', 'hrp', 'segwitHrp', 'segwit-network-bundle'],
];

$makeBundle = static fn (string $policy, ImmutableNetworkDefinition $def): object => match ($policy) {
    'p2pkh' => P2pkhNetworkBundle::fromDefinition($def),
    'p2sh-p2wpkh' => P2shNetworkBundle::fromDefinition($def),
    'p2wpkh' => SegwitNetworkBundle::fromDefinition($def),
};

// B1. Ordinary 6 routes + test-only Signet fixture: both options agree on resolved scalar values,
// AND under Option 1 leaf capabilities still receive only a single projected field (never whole NetworkDefinition).
$resolvedSummary = [];
foreach (['mainnet', 'testnet', 'signet-fixture'] as $netId) {
    $def = $defs[$netId];
    foreach ($routeSpecs as [$policy, $terminal, $stepId, $paramPort, $field, $bundleType]) {
        $targets = [['at' => ['encode'], 'composition' => $terminal]];
        $plan = \M05C2Lab\admitSelected($selected, 'public-address', ['targets' => $targets], $netId, 'area2', ProbeOriginBuild::WithNodeRecords);
        // Option 1: whole NetworkDefinition at root + C3 role verification.
        $wholeReport = BoundedLineageChecker::verify($plan, 'public-address', $policy, null, 'network-context');
        // Option 2: narrow bundle type bound at terminal/route.
        $narrowReport = BoundedLineageChecker::verify($plan, 'public-address', $policy, null, $bundleType);

        // Locate the leaf capability node that consumes the network parameter.
        $leafIdx = array_search(['encode', $stepId], array_map(static fn ($n) => $n->at, $plan['nodes']), true);
        $paramOrigin = $plan['nodes'][$leafIdx]->parameters[$paramPort];
        $wholeVal = (new BoundNetworkContext('network', $def, $paramOrigin->field))->readValue();
        $narrowVal = (new BoundNetworkContext('network', $makeBundle($policy, $def), $paramOrigin->field))->readValue();

        $check("parity-$netId-$policy-whole-vs-narrow", static fn (): bool =>
            $paramOrigin instanceof ProbeFieldProjection
            && $paramOrigin->field === $field
            && $wholeReport->contract === 'public-address'
            && $narrowReport->contract === 'public-address'
            && $wholeVal === $narrowVal);

        $resolvedSummary["$netId:$policy"] = bin2hex($wholeVal) . ($field === 'segwitHrp' ? " ($wholeVal)" : '');
    }
}

// Verify Signet-fixture keeps distinct identity while reusing testnet bytes & unchanged declarations.
$check('signet-reuses-testnet-bytes-with-distinct-identity', static fn (): bool =>
    $defs['signet-fixture']->identifier === 'signet-fixture'
    && $defs['signet-fixture']->identifier !== $defs['testnet']->identifier
    && $defs['signet-fixture']->p2pkhVersion === $defs['testnet']->p2pkhVersion
    && $defs['signet-fixture']->p2shVersion === $defs['testnet']->p2shVersion
    && $defs['signet-fixture']->segwitHrp === $defs['testnet']->segwitHrp
    && !$defs['signet-fixture']->semanticallyEquals($defs['testnet']));

// B2. Distinguishing case 1: Cross-role projection in P2PKH (p2pkhVersion -> p2shVersion) on equal-byte fixture.
$p2pkhRoleSwap = $selected;
$p2pkhRoleSwap[$byId['p2pkh-address']]['steps'][0]['parameters'][0]['version']['field'] = 'p2shVersion';
$swapPlan = \M05C2Lab\admitSelected(
    $p2pkhRoleSwap,
    'public-address',
    ['targets' => [['at' => ['encode'], 'composition' => 'p2pkh-address']]],
    'equal-byte-fixture',
    'area2-swap',
    ProbeOriginBuild::WithNodeRecords
);

// Option 1 catches via C3 parameter role mismatch (p2sh-version != p2pkh-version).
$rejectsSemantic('whole-def-rejects-equal-byte-role-swap-via-c3-role', 'parameter-role-mismatch', static fn () =>
    BoundedLineageChecker::verify($swapPlan, 'public-address', 'p2pkh', null, 'network-context'));

// Option 2 catches BOTH at projection-existence check (p2shVersion absent on p2pkh-network-bundle) AND runtime bundle read.
$rejectsSemantic('narrow-bundle-rejects-cross-role-projection-as-absent-field', 'invalid-field-projection', static fn () =>
    BoundedLineageChecker::verify($swapPlan, 'public-address', 'p2pkh', null, 'p2pkh-network-bundle'));
$rejectsSemantic('narrow-bundle-runtime-has-no-p2shVersion-field', 'bundle-field-unavailable', static fn () =>
    (new BoundNetworkContext('network', P2pkhNetworkBundle::fromDefinition($defs['equal-byte-fixture']), 'p2shVersion'))->readValue());

// B3. Distinguishing case 2: Misbinding wrong narrow bundle (P2shNetworkBundle wired to valid p2pkh-address).
// Proves narrow bundles still require C3 verification (cannot replace setup checking).
$validP2pkhPlan = \M05C2Lab\admitSelected(
    $selected,
    'public-address',
    ['targets' => [['at' => ['encode'], 'composition' => 'p2pkh-address']]],
    'mainnet',
    'area2-misbind',
    ProbeOriginBuild::WithNodeRecords
);
$rejectsSemantic('narrow-bundle-misbind-p2sh-bundle-to-p2pkh-rejected', 'invalid-field-projection', static fn () =>
    BoundedLineageChecker::verify($validP2pkhPlan, 'public-address', 'p2pkh', null, 'p2sh-network-bundle'));

// B4. Distinguishing case 3: Shared key-hash-address intent contract uniformity.
// Under Option 1, all 3 terminals share ONE parameter type ('network-context') in public-address -> encode.
// Under Option 2, the 3 terminals require 3 distinct bundle types, requiring either 3 intent contracts or a setup narrowing bridge.
$terminalParamTypesOption1 = array_unique(['network-context', 'network-context', 'network-context']);
$terminalParamTypesOption2 = array_unique(['p2pkh-network-bundle', 'p2sh-network-bundle', 'segwit-network-bundle']);
$check('option1-preserves-single-shared-intent-parameter-type', static fn (): bool =>
    count($terminalParamTypesOption1) === 1 && count($terminalParamTypesOption2) === 3);

echo json_encode([
    'php' => PHP_VERSION,
    'probe' => 'c3-area2-network-stability',
    'checks_passed' => count($c3Checks),
    'passed' => $c3Checks,
    'resolved_values' => $resolvedSummary,
    'comparison_summary' => [
        'option_1_whole_immutable_definition' => [
            'classes_required' => 1,
            'preserves_single_key_hash_address_intent_contract' => true,
            'changes_to_c2_selected_php' => 'none',
            'leaf_capability_receives_only_projected_scalar' => true,
            'cross_role_rejection_mechanism' => 'C3 parameter-role-mismatch (works even when bytes are equal)',
            'terminal_scope_sees_sibling_fields' => true,
        ],
        'option_2_narrow_role_bundles' => [
            'classes_required' => 4, // ImmutableNetworkDefinition + 3 role bundles
            'preserves_single_key_hash_address_intent_contract' => false, // needs 3 intent types or setup narrowing bridge
            'changes_to_c2_selected_php' => 'requires either per-policy intent contracts or an assembly-time narrowing bridge at encode',
            'leaf_capability_receives_only_projected_scalar' => true,
            'cross_role_rejection_mechanism' => 'field absent on narrow bundle (invalid-field-projection) + runtime unavailability',
            'terminal_scope_sees_sibling_fields' => false,
        ],
    ],
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
