<?php
declare(strict_types=1);

namespace M05C5Lab;

use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C3Lab\SemanticRejected;

require_once __DIR__ . '/ownership-recovery-models.php';

// Offline M05/C5 laboratory models (Slice 2: Areas 4 and 5).
// Non-frozen exploratory models layered directly over Slice 1 (M05C5Lab) and C2–C4 machinery:
//   - Sub-area 4.1: ProvisionedNetworkDefinitions pair-list provisioning & immutability
//   - Sub-area 4.2: AccountPublicKeySource provisioning (4A vs 4B vs 4C)
//   - Sub-area 4.3: Explicit closed 1-to-1 ProviderWiring boundary (5A vs 5B vs 5C)
//   - Area 5 support: raw mixed ingress guards for F3 weak-caller (declare(strict_types=0)) replay

final class ProvisioningException extends \RuntimeException
{
    public function __construct(
        public readonly string $reason,
        public readonly ?string $detail = null,
        ?string $message = null,
    ) {
        parent::__construct($message ?? ($detail !== null ? "$reason:$detail" : $reason));
    }
}

// =========================================================================
// Sub-area 4.1 — ProvisionedNetworkDefinitions (Pair-List, Zero I/O)
// =========================================================================

/**
 * Immutable pair-list-provisioned NetworkDefinitions container aligned with PHP-CONTRACTS.md
 * failure categories:
 *   - fromEntries(): pair-list provisioning (zero file/network/DB/container I/O), rejects
 *     duplicate fields, duplicate network identifiers, invalid hex/HRP/policies/versions with
 *     INVALID_DEFINITION.
 *   - get(mixed $identifier): distinguishes wrong raw type / empty string (MALFORMED_INPUT)
 *     from well-typed unknown identifier (UNSUPPORTED_INTENT).
 *   - resolveEquivalent(mixed $network): enforces value-based semanticallyEquals() (conflicting
 *     parameters under same identifier -> INVALID_DEFINITION).
 */
final readonly class ProvisionedNetworkDefinitions
{
    /** @param array<string, Network> $byId */
    private function __construct(private array $byId) {}

    public static function fromEntries(mixed $entries): self
    {
        if (!is_array($entries) || !array_is_list($entries) || $entries === []) {
            throw new ProvisioningException('INVALID_DEFINITION', 'entries-not-nonempty-list');
        }
        $byId = [];
        foreach ($entries as $row) {
            try {
                $def = Network::fromEntries($row);
            } catch (SemanticRejected $e) {
                throw new ProvisioningException('INVALID_DEFINITION', $e->reason, $e->getMessage());
            }
            $id = '' . $def->identifier;
            if (isset($byId[$id])) {
                throw new ProvisioningException('INVALID_DEFINITION', 'duplicate-network-identifier', "Duplicate network identifier '$id'");
            }
            $byId[$id] = $def;
        }
        return new self($byId);
    }

    public function get(mixed $identifier): Network
    {
        if (!is_string($identifier) || $identifier === '') {
            throw new ProvisioningException('MALFORMED_INPUT', 'malformed-input', 'Network identifier must be a non-empty string');
        }
        return $this->byId[$identifier]
            ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'unsupported-intent', "Unsupported network '$identifier'");
    }

    public function resolveEquivalent(mixed $network): Network
    {
        if (!$network instanceof Network) {
            throw new ProvisioningException('MALFORMED_INPUT', 'non-network-definition', 'Expected ImmutableNetworkDefinition');
        }
        $bound = $this->byId[$network->identifier]
            ?? throw new ProvisioningException('UNSUPPORTED_INTENT', 'unsupported-intent', "Unsupported network '{$network->identifier}'");
        if (!$bound->semanticallyEquals($network)) {
            throw new ProvisioningException(
                'INVALID_DEFINITION',
                'conflicting-network-definition',
                "Supplied definition for '{$network->identifier}' conflicts with provisioned definition"
            );
        }
        return $bound;
    }

    /** @return array<string, Network> Detached view copy */
    public function all(): array
    {
        $copy = [];
        foreach ($this->byId as $id => $def) {
            $copy['' . $id] = $def;
        }
        return $copy;
    }

    /** Bridges directly to Slice 1 NetworkDefinitions without re-parsing entries. */
    public function toSelectorDefinitions(): NetworkDefinitions
    {
        return NetworkDefinitions::fromDefinitions(array_values($this->byId));
    }

    public function __serialize(): array { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
    public function __unserialize(array $data): void { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
}

// =========================================================================
// Sub-area 4.2 — AccountPublicKeySource Provisioning (4A vs 4B vs 4C)
// =========================================================================

final readonly class AdmittedLabKey
{
    public function __construct(
        public string $serializedKey,
        public string $networkId,
        public string $policy,
        public int $depth,
    ) {}

    public function __serialize(): array { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
    public function __unserialize(array $data): void { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
}

interface KeyAdmission
{
    public function admit(string $extendedPublicKey, Network $network, string $policy): AdmittedLabKey;
}

/**
 * Pure laboratory key-admission double (zero cryptographic algorithms or standardized codecs).
 * Token grammar:
 *   - "valid:<network>:<policy>:d<depth>:<tag>" (depth 0..255; validates exact network & policy)
 *   - "malformed:..."            -> MALFORMED_INPUT
 *   - "unsupported-version:..."  -> UNSUPPORTED_VERSION
 *   - "provider-fault:..."       -> PROVIDER_FAILURE
 *   - "env-fault:..."            -> ENVIRONMENT_FAILURE
 */
final class LabKeyAdmission implements KeyAdmission
{
    public int $calls = 0;

    /** @var list<array{key: string, network: string, policy: string}> */
    public array $log = [];

    public bool $providerDown = false;

    public function admit(string $extendedPublicKey, Network $network, string $policy): AdmittedLabKey
    {
        ++$this->calls;
        $this->log[] = ['key' => $extendedPublicKey, 'network' => $network->identifier, 'policy' => $policy];

        if ($this->providerDown || str_starts_with($extendedPublicKey, 'provider-fault:')) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'provider-fault');
        }
        if (str_starts_with($extendedPublicKey, 'env-fault:')) {
            throw new ProvisioningException('ENVIRONMENT_FAILURE', 'environment-fault');
        }
        if (str_starts_with($extendedPublicKey, 'unsupported-version:')) {
            throw new ProvisioningException('UNSUPPORTED_VERSION', 'unsupported-version');
        }
        if (preg_match('/\Avalid:([a-z0-9-]+):([a-z0-9-]+):d([0-9]{1,3}):[A-Za-z0-9_-]+\z/', $extendedPublicKey, $m) !== 1) {
            throw new ProvisioningException('MALFORMED_INPUT', 'malformed-key');
        }
        $keyNet = $m[1];
        $keyPol = $m[2];
        $depth = (int) $m[3];
        if ($depth < 0 || $depth > 255) {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-depth');
        }
        if ($keyNet !== $network->identifier || $keyPol !== $policy) {
            throw new ProvisioningException('INCOMPATIBLE_INTENT', 'incompatible-intent');
        }
        return new AdmittedLabKey('' . $extendedPublicKey, $network->identifier, $policy, $depth);
    }
}

/**
 * Shared Phase-1 row parser for AccountPublicKeySource (pair-list rows, exact raw PHP types).
 *
 * @return array{network: string, networkDef: Network, policy: string, account: int, extendedPublicKey: string, tupleKey: string}
 */
function parseAccountRowPhase1(mixed $row, ProvisionedNetworkDefinitions $definitions): array
{
    if (!is_array($row) || !array_is_list($row)) {
        throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'row-not-list');
    }
    $required = ['network', 'policy', 'account', 'extendedPublicKey'];
    $map = [];
    foreach ($row as $pair) {
        if (!is_array($pair) || !array_is_list($pair) || count($pair) !== 2) {
            throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'malformed-pair');
        }
        [$field, $value] = $pair;
        if (!is_string($field) || !in_array($field, $required, true)) {
            throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'unknown-field');
        }
        if (array_key_exists($field, $map)) {
            throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'duplicate-field');
        }
        $map[$field] = $value;
    }
    if (count($map) !== count($required)) {
        throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'missing-field');
    }

    $netId = $map['network'];
    if (!is_string($netId) || $netId === '') {
        throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'invalid-network-type');
    }
    try {
        $netDef = $definitions->get($netId);
    } catch (ProvisioningException) {
        throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'unknown-network');
    }

    $policy = $map['policy'];
    if (!is_string($policy) || $policy === '') {
        throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'invalid-policy-type');
    }
    if (!isset(ADMITTED_POLICIES[$policy]) || !isset($netDef->versionsByPolicy()[$policy])) {
        throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'unsupported-policy');
    }

    $account = $map['account'];
    if (!is_int($account) || $account < 0 || $account > 2147483647) {
        throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'invalid-account');
    }

    $keyText = $map['extendedPublicKey'];
    if (!is_string($keyText) || $keyText === '' || strlen($keyText) > 160) {
        throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'invalid-key-text');
    }

    $detachedNet = '' . $netDef->identifier;
    $detachedPolicy = '' . $policy;
    $detachedKey = '' . $keyText;
    return [
        'network' => $detachedNet,
        'networkDef' => $netDef,
        'policy' => $detachedPolicy,
        'account' => $account,
        'extendedPublicKey' => $detachedKey,
        'tupleKey' => $detachedNet . "\0" . $detachedPolicy . "\0" . $account,
    ];
}

/**
 * Candidate 4A (recommended): Two-phase atomic eager AccountPublicKeySource.
 *   - Phase 1 validates ALL row shapes, exact raw types, network/policy support, and tuple
 *     uniqueness with ZERO KeyAdmission calls.
 *   - Phase 2 eagerly validates every key through generic KeyAdmission (preserves PROVIDER_FAILURE
 *     and ENVIRONMENT_FAILURE; maps key/intent defects to INVALID_ACCOUNT_SOURCE; admits depth
 *     254/255 per C4 C1 so PATH_BOUNDS occurs at request time in parity with generic [0, index]).
 *   - keyFor() validates raw types, enforces value-based NetworkDefinition equivalence
 *     (conflict -> INVALID_DEFINITION), and returns the exact retained original serialized string.
 */
final readonly class AccountPublicKeySource
{
    /** @param array<string, string> $keysByTuple */
    private function __construct(
        private ProvisionedNetworkDefinitions $definitions,
        private array $keysByTuple,
    ) {}

    public static function fromEntries(
        mixed $entries,
        ProvisionedNetworkDefinitions $definitions,
        KeyAdmission $admission,
    ): self {
        if (!is_array($entries) || !array_is_list($entries)) {
            throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'entries-not-list');
        }
        if ($entries === []) {
            return new self($definitions, []);
        }

        // Phase 1: complete structural, type, support, and duplicate-tuple validation before ANY admission call.
        $validatedRows = [];
        $seenTuples = [];
        foreach ($entries as $row) {
            $parsed = parseAccountRowPhase1($row, $definitions);
            $tupleKey = $parsed['tupleKey'];
            if (isset($seenTuples[$tupleKey])) {
                throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'duplicate-tuple');
            }
            $seenTuples[$tupleKey] = true;
            $validatedRows[] = $parsed;
        }
        unset($seenTuples);

        // Phase 2: eager key admission via generic KeyAdmission (retaining only original serialized strings).
        $keysByTuple = [];
        foreach ($validatedRows as $row) {
            try {
                $admission->admit($row['extendedPublicKey'], $row['networkDef'], $row['policy']);
            } catch (ProvisioningException $e) {
                if ($e->reason === 'PROVIDER_FAILURE' || $e->reason === 'ENVIRONMENT_FAILURE') {
                    throw $e;
                }
                throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'key-admission-failed:' . $e->reason);
            }
            $keysByTuple[$row['tupleKey']] = $row['extendedPublicKey'];
        }
        unset($validatedRows);

        return new self($definitions, $keysByTuple);
    }

    public function keyFor(mixed $network, mixed $policy, mixed $account): string
    {
        $bound = $this->definitions->resolveEquivalent($network);
        if (!is_string($policy) || $policy === '') {
            throw new ProvisioningException('MALFORMED_INPUT', 'invalid-policy-type');
        }
        if (!isset(ADMITTED_POLICIES[$policy]) || !isset($bound->versionsByPolicy()[$policy])) {
            throw new ProvisioningException('UNSUPPORTED_INTENT', 'unsupported-policy');
        }
        if (!is_int($account) || $account < 0 || $account > 2147483647) {
            throw new ProvisioningException('PATH_BOUNDS', 'invalid-account');
        }
        $tupleKey = $bound->identifier . "\0" . $policy . "\0" . $account;
        if (!isset($this->keysByTuple[$tupleKey])) {
            throw new ProvisioningException('MISSING_ACCOUNT_MAPPING', 'missing-account-mapping');
        }
        return '' . $this->keysByTuple[$tupleKey];
    }

    public function count(): int
    {
        return count($this->keysByTuple);
    }

    public function __serialize(): array { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
    public function __unserialize(array $data): void { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
}

/**
 * Candidate 4B (negative control): Single-pass interleaved validation (calls admission on earlier
 * rows before later shape/duplicate failures) and lazy validation (skips eager admission at setup).
 */
final readonly class InterleavedOrLazyAccountSource
{
    /** @param array<string, string> $keysByTuple */
    private function __construct(
        private ProvisionedNetworkDefinitions $definitions,
        private array $keysByTuple,
    ) {}

    public static function fromEntriesInterleaved(
        mixed $entries,
        ProvisionedNetworkDefinitions $definitions,
        KeyAdmission $admission,
    ): self {
        if (!is_array($entries) || !array_is_list($entries)) {
            throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'entries-not-list');
        }
        $keysByTuple = [];
        foreach ($entries as $row) {
            $parsed = parseAccountRowPhase1($row, $definitions);
            if (isset($keysByTuple[$parsed['tupleKey']])) {
                throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'duplicate-tuple');
            }
            // Defect: calls admission immediately per row before validating all remaining rows!
            try {
                $admission->admit($parsed['extendedPublicKey'], $parsed['networkDef'], $parsed['policy']);
            } catch (ProvisioningException $e) {
                if ($e->reason === 'PROVIDER_FAILURE' || $e->reason === 'ENVIRONMENT_FAILURE') {
                    throw $e;
                }
                throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'key-admission-failed:' . $e->reason);
            }
            $keysByTuple[$parsed['tupleKey']] = $parsed['extendedPublicKey'];
        }
        return new self($definitions, $keysByTuple);
    }

    public static function fromEntriesLazy(mixed $entries, ProvisionedNetworkDefinitions $definitions): self
    {
        if (!is_array($entries) || !array_is_list($entries)) {
            throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'entries-not-list');
        }
        $keysByTuple = [];
        foreach ($entries as $row) {
            $parsed = parseAccountRowPhase1($row, $definitions);
            if (isset($keysByTuple[$parsed['tupleKey']])) {
                throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'duplicate-tuple');
            }
            // Defect: skips eager key admission altogether!
            $keysByTuple[$parsed['tupleKey']] = $parsed['extendedPublicKey'];
        }
        return new self($definitions, $keysByTuple);
    }

    public function keyFor(Network $network, string $policy, int $account): string
    {
        $bound = $this->definitions->resolveEquivalent($network);
        $tupleKey = $bound->identifier . "\0" . $policy . "\0" . $account;
        return $this->keysByTuple[$tupleKey]
            ?? throw new ProvisioningException('MISSING_ACCOUNT_MAPPING', 'missing-account-mapping');
    }
}

/**
 * Candidate 4C (negative control): Eager provisioning that either rejects depth >= 254 at setup
 * (violating C4 C1) or caches prevalidated AdmittedLabKey nodes (skipping generic admission at
 * request time and breaking runtime provider-fault parity).
 */
final readonly class ShortcutAndDepthRejectingAccountSource
{
    /** @param array<string, AdmittedLabKey> $cachedNodes */
    private function __construct(
        private ProvisionedNetworkDefinitions $definitions,
        private array $cachedNodes,
    ) {}

    public static function fromEntries(
        mixed $entries,
        ProvisionedNetworkDefinitions $definitions,
        KeyAdmission $admission,
        bool $rejectDepthAtProvisioning = false,
    ): self {
        if (!is_array($entries) || !array_is_list($entries)) {
            throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'entries-not-list');
        }
        $validated = [];
        $seen = [];
        foreach ($entries as $row) {
            $parsed = parseAccountRowPhase1($row, $definitions);
            if (isset($seen[$parsed['tupleKey']])) {
                throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'duplicate-tuple');
            }
            $seen[$parsed['tupleKey']] = true;
            $validated[] = $parsed;
        }
        $cachedNodes = [];
        foreach ($validated as $row) {
            $node = $admission->admit($row['extendedPublicKey'], $row['networkDef'], $row['policy']);
            if ($rejectDepthAtProvisioning && $node->depth >= 254) {
                // Defect (C4 C1 anti-optimization): rejects valid depth-254/255 keys at provisioning!
                throw new ProvisioningException('INVALID_ACCOUNT_SOURCE', 'depth-254-rejected-at-provisioning');
            }
            $cachedNodes[$row['tupleKey']] = $node;
        }
        return new self($definitions, $cachedNodes);
    }

    public function cachedNodeFor(Network $network, string $policy, int $account): AdmittedLabKey
    {
        $bound = $this->definitions->resolveEquivalent($network);
        $tupleKey = $bound->identifier . "\0" . $policy . "\0" . $account;
        return $this->cachedNodes[$tupleKey]
            ?? throw new ProvisioningException('MISSING_ACCOUNT_MAPPING', 'missing-account-mapping');
    }
}

/**
 * Minimal generic vs receiving parity harness for verifying C4 C1 (depth 254/255 request-time
 * PATH_BOUNDS parity) and runtime provider-fault parity between 4A and 4C.
 */
final class ReceivingParityHarness
{
    /** @param list<int> $relativePath */
    public static function deriveGeneric(
        KeyAdmission $admission,
        Network $network,
        string $policy,
        string $serializedKey,
        array $relativePath,
    ): array {
        $node = $admission->admit($serializedKey, $network, $policy);
        if (count($relativePath) > 255 - $node->depth) {
            throw new ProvisioningException('PATH_BOUNDS', 'insufficient-remaining-depth');
        }
        return [
            'network' => $network->identifier,
            'policy' => $policy,
            'relativePath' => $relativePath,
            'address' => "addr:{$network->identifier}:{$policy}:" . implode('-', $relativePath),
        ];
    }

    public static function deriveReceiving4A(
        AccountPublicKeySource $source,
        KeyAdmission $admission,
        Network $network,
        string $policy,
        int $account,
        int $index,
    ): array {
        $key = $source->keyFor($network, $policy, $account);
        $generic = self::deriveGeneric($admission, $network, $policy, $key, [0, $index]);
        return [
            'address' => $generic['address'],
            'network' => $generic['network'],
            'policy' => $generic['policy'],
            'account' => $account,
            'branch' => 0,
            'index' => $index,
        ];
    }

    public static function deriveReceiving4CShortcut(
        ShortcutAndDepthRejectingAccountSource $source,
        Network $network,
        string $policy,
        int $account,
        int $index,
    ): array {
        // Defect: bypasses KeyAdmission::admit() using cached prevalidated node!
        $node = $source->cachedNodeFor($network, $policy, $account);
        if (2 > 255 - $node->depth) {
            throw new ProvisioningException('PATH_BOUNDS', 'insufficient-remaining-depth');
        }
        return [
            'address' => "addr:{$network->identifier}:{$policy}:0-$index",
            'network' => $network->identifier,
            'policy' => $policy,
            'account' => $account,
            'branch' => 0,
            'index' => $index,
        ];
    }
}

// =========================================================================
// Sub-area 4.3 — Explicit Provider Wiring Boundary (5A vs 5B vs 5C)
// =========================================================================

interface Sha256Provider
{
    public function hash(string $bytes): string;
}

interface Ripemd160Provider
{
    public function hash(string $bytes): string;
}

interface HmacSha512Provider
{
    public function mac(string $key, string $data): string;
}

interface PublicPointOperationsProvider
{
    public function admit(string $compressed): string;
    public function addScalar(string $compressed, string $tweak): string;
}

interface Base58CheckProvider
{
    public function decode(string $text): string;
    public function encode(string $payload): string;
}

interface SegwitV0KeyHashEncoderProvider
{
    public function encode(string $hrp, string $program): string;
}

const REQUIRED_PROVIDER_CONTRACTS = [
    'sha256' => Sha256Provider::class,
    'ripemd160' => Ripemd160Provider::class,
    'hmac-sha512' => HmacSha512Provider::class,
    'public-point-operations' => PublicPointOperationsProvider::class,
    'base58check' => Base58CheckProvider::class,
    'segwit-v0-keyhash-encoder' => SegwitV0KeyHashEncoderProvider::class,
];

/**
 * Injectable runtime environment capability check for ProviderWiring (no host-extension assumptions).
 */
final readonly class LabEnvironmentCheck
{
    /** @param array<string, bool> $facilities */
    public function __construct(
        private array $facilities = [
            'php-64bit' => true,
            'hash-sha256' => true,
            'hash-ripemd160' => true,
            'hash-hmac-sha512' => true,
            'ecc-backend' => true,
        ],
    ) {}

    public function verify(): void
    {
        foreach ($this->facilities as $name => $available) {
            if ($available !== true) {
                throw new ProvisioningException('ENVIRONMENT_FAILURE', 'missing-facility:' . $name);
            }
        }
    }
}

// Deterministic lab provider doubles (zero cryptographic algorithms implemented).

final readonly class LabSha256Provider implements Sha256Provider
{
    public function __construct(public string $label = 'lab-sha256') {}
    public function hash(string $bytes): string { return str_pad("sha256:$bytes", 32, "\x00"); }
}

final readonly class LabRipemd160Provider implements Ripemd160Provider
{
    public function __construct(public string $label = 'lab-ripemd160') {}
    public function hash(string $bytes): string { return str_pad("rmd160:$bytes", 20, "\x00"); }
}

final readonly class LabHmacSha512Provider implements HmacSha512Provider
{
    public function __construct(public string $label = 'lab-hmac512') {}
    public function mac(string $key, string $data): string { return str_pad("hmac:$key:$data", 64, "\x00"); }
}

final readonly class LabPublicPointOperationsProvider implements PublicPointOperationsProvider
{
    public function __construct(
        public string $label = 'lab-ecc',
        public bool $faultOnAdmit = false,
        public ?string $badReturn = null,
    ) {}

    public function admit(string $compressed): string
    {
        if ($this->faultOnAdmit) {
            throw new \RuntimeException('vendor-ecc-internal-crash');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return $compressed;
    }

    public function addScalar(string $compressed, string $tweak): string
    {
        return $compressed;
    }
}

final readonly class LabBase58CheckProvider implements Base58CheckProvider
{
    public function __construct(
        public string $label = 'lab-b58',
        public bool $faultOnEncode = false,
        public ?string $overridePrefix = null,
        public ?string $badReturn = null,
    ) {}

    public function decode(string $text): string
    {
        return "decoded:$text";
    }

    public function encode(string $payload): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException('vendor-base58-failure');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return ($this->overridePrefix ?? 'b58:') . bin2hex($payload);
    }
}

final readonly class LabSegwitV0EncoderProvider implements SegwitV0KeyHashEncoderProvider
{
    public function __construct(public string $label = 'lab-segwit') {}
    public function encode(string $hrp, string $program): string { return $hrp . '1q' . bin2hex($program); }
}

/**
 * Helper building a complete valid pair-list of the 6 required lower provider contracts.
 *
 * @param array<string, object> $overrides
 * @return list<array{0: string, 1: object}>
 */
function defaultProviderEntries(array $overrides = []): array
{
    $defaults = [
        'sha256' => new LabSha256Provider(),
        'ripemd160' => new LabRipemd160Provider(),
        'hmac-sha512' => new LabHmacSha512Provider(),
        'public-point-operations' => new LabPublicPointOperationsProvider(),
        'base58check' => new LabBase58CheckProvider(),
        'segwit-v0-keyhash-encoder' => new LabSegwitV0EncoderProvider(),
    ];
    $entries = [];
    foreach ($defaults as $contract => $provider) {
        $entries[] = [$contract, $overrides[$contract] ?? $provider];
    }
    return $entries;
}

/**
 * Candidate 5A (recommended): Explicit closed 1-to-1 ProviderWiring separate from definitions
 * and composition declarations.
 *   - Pair-list provisioning preserves duplicate contract entries before normalization.
 *   - Rejects missing, unknown/extra, duplicate contracts, non-string contract names, and
 *     non-object/null/closure/wrong-interface providers with INVALID_DEFINITION.
 *   - Runs explicit environment capability check (ENVIRONMENT_FAILURE on missing facility).
 *   - Zero runtime fallback or autodetection; normalizes provider throw / invalid shape to
 *     PROVIDER_FAILURE and aborts immediately.
 */
final readonly class ProviderWiring
{
    /** @param array<string, object> $providers */
    private function __construct(private array $providers) {}

    public static function fromEntries(mixed $entries, ?LabEnvironmentCheck $envCheck = null): self
    {
        if (!is_array($entries) || !array_is_list($entries)) {
            throw new ProvisioningException('INVALID_DEFINITION', 'entries-not-list');
        }
        $bound = [];
        foreach ($entries as $pair) {
            if (!is_array($pair) || !array_is_list($pair) || count($pair) !== 2) {
                throw new ProvisioningException('INVALID_DEFINITION', 'malformed-pair');
            }
            [$contract, $provider] = $pair;
            if (!is_string($contract) || $contract === '') {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-contract-name');
            }
            if (!isset(REQUIRED_PROVIDER_CONTRACTS[$contract])) {
                throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract', "Unknown contract '$contract'");
            }
            if (isset($bound[$contract])) {
                throw new ProvisioningException('INVALID_DEFINITION', 'duplicate-contract', "Duplicate contract '$contract'");
            }
            $expectedInterface = REQUIRED_PROVIDER_CONTRACTS[$contract];
            if (!is_object($provider) || $provider instanceof \Closure || !$provider instanceof $expectedInterface) {
                throw new ProvisioningException('INVALID_DEFINITION', 'invalid-provider', "Provider for '$contract' must implement $expectedInterface");
            }
            $bound['' . $contract] = $provider;
        }
        if (count($bound) !== count(REQUIRED_PROVIDER_CONTRACTS)) {
            throw new ProvisioningException('INVALID_DEFINITION', 'missing-contract');
        }
        ($envCheck ?? new LabEnvironmentCheck())->verify();
        return new self($bound);
    }

    public function providerFor(string $contract): object
    {
        return $this->providers[$contract]
            ?? throw new ProvisioningException('INVALID_DEFINITION', 'unknown-contract');
    }

    /** Boundary-normalized invocation for base58check-encode (immediate abort, zero fallback). */
    public function encodeBase58Check(string $payload): string
    {
        /** @var Base58CheckProvider $provider */
        $provider = $this->providers['base58check'];
        try {
            $encoded = $provider->encode($payload);
        } catch (\Throwable) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'base58check-provider-threw');
        }
        if ($encoded === '') {
            throw new ProvisioningException('PROVIDER_FAILURE', 'base58check-empty-output');
        }
        return $encoded;
    }

    /** Boundary-normalized invocation for public-point-operations::admit (immediate abort, zero fallback). */
    public function admitPublicPoint(string $compressed): string
    {
        /** @var PublicPointOperationsProvider $provider */
        $provider = $this->providers['public-point-operations'];
        try {
            $admitted = $provider->admit($compressed);
        } catch (\Throwable) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'point-provider-threw');
        }
        if (strlen($admitted) !== 33) {
            throw new ProvisioningException('PROVIDER_FAILURE', 'point-invalid-width');
        }
        return $admitted;
    }

    public function __serialize(): array { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
    public function __unserialize(array $data): void { throw new ProvisioningException('INVALID_DEFINITION', 'serialization-disabled'); }
}

/**
 * Candidate 5B (negative control): Fallback chain / autodetection ([primary, secondary]).
 * Demonstrates violation of immediate-abort and no-runtime-fallback invariants when primary faults.
 */
final readonly class FallbackChainProviderWiring
{
    /** @param list<Base58CheckProvider> $base58Chain */
    public function __construct(private array $base58Chain) {}

    /** @return array{address: string, usedIndex: int} */
    public function encodeWithSilentFallback(string $payload): array
    {
        foreach ($this->base58Chain as $idx => $provider) {
            try {
                return ['address' => $provider->encode($payload), 'usedIndex' => $idx];
            } catch (\Throwable) {
                // Defect: silently swallows primary failure and falls back to secondary!
                continue;
            }
        }
        throw new ProvisioningException('PROVIDER_FAILURE', 'all-providers-failed');
    }
}

/**
 * Candidate 5C (negative control): Provider references embedded inside NetworkDefinition or
 * composition declaration data. Demonstrates violation of Separate Data Responsibilities:
 * breaks pure-data admission, data-only semantic equivalence, and unchanged-declaration reuse.
 */
final readonly class EmbeddedProviderDefinition
{
    public function __construct(
        public string $identifier,
        public string $p2pkhVersion,
        public Base58CheckProvider $encoder,
    ) {}

    public function equalsIncludingEmbeddedProvider(self $other): bool
    {
        return $this->identifier === $other->identifier
            && $this->p2pkhVersion === $other->p2pkhVersion
            && $this->encoder === $other->encoder;
    }
}

/**
 * Combined C4 + C5 structural assembly builder (for the 200-sample end-to-end budget benchmark).
 * Zero crypto/codec work in structural mode; optional AccountPublicKeySource provisioning runs
 * separately when requested.
 *
 * @param list<array<string, mixed>> $source
 * @param array<string, array{network: string, policy: string, set: string, root: string, targets: list<array{at: list<string>, composition: string}>}> $routeTable
 * @param list<array{0: string, 1: object}> $providerEntries
 * @param ?list<list<array{0: string, 1: mixed}>> $accountEntries
 */
function buildFullC5AssemblyWithProvisioning(
    array $source,
    array $routeTable,
    array $providerEntries,
    ?LabEnvironmentCheck $envCheck = null,
    ?array $accountEntries = null,
    ?KeyAdmission $accountAdmission = null,
): array {
    $provDefs = ProvisionedNetworkDefinitions::fromEntries([
        ShippedCatalogues::mainnetEntries(),
        ShippedCatalogues::testnetEntries(),
    ]);
    $wiring = ProviderWiring::fromEntries($providerEntries, $envCheck);
    $selectorDefs = $provDefs->toSelectorDefinitions();
    $assembly = buildVerifiedAssemblyData(
        $source,
        $selectorDefs,
        $routeTable,
        '3A',
        ShippedCatalogues::REVISION_M07_V1,
        null,
    );
    unset($selectorDefs);

    $result = [
        'assembly' => $assembly,
        'networkDefinitions' => $provDefs,
        'providerWiring' => $wiring,
    ];
    if ($accountEntries !== null) {
        $result['accountSource'] = AccountPublicKeySource::fromEntries(
            $accountEntries,
            $provDefs,
            $accountAdmission ?? new LabKeyAdmission(),
        );
    }
    return $result;
}
