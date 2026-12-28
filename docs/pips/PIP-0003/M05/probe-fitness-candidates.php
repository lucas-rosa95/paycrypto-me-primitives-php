<?php
declare(strict_types=1);

namespace PayCryptoMe\FitnessLab;

use M05C5Lab\LabEnvironmentCheck as C5LabEnvironmentCheck;
use M05C5Lab\NetworkDefinitions as C5NetworkDefinitions;
use M05C5Lab\ProviderWiring as C5ProviderWiring;
use M05C6Lab\LabC6Base58CheckProvider;
use M05C6Lab\LabC6HmacSha512Provider;
use M05C6Lab\LabC6PublicPointOperationsProvider;
use M05C6Lab\LabC6Ripemd160Provider;
use M05C6Lab\LabC6SegwitV0EncoderProvider;
use M05C6Lab\LabC6Sha256Provider;
use M05C6Lab\ShippedAssemblyV6;
use PayCryptoMe\FitnessLab\CandidateA\AssemblyInspectionView;
use PayCryptoMe\FitnessLab\CandidateA\AssemblyLimits;
use PayCryptoMe\FitnessLab\CandidateA\BoundRoute;
use PayCryptoMe\FitnessLab\CandidateA\ContractSpec;
use PayCryptoMe\FitnessLab\CandidateA\LineageFact;
use PayCryptoMe\FitnessLab\CandidateA\CoreException;
use PayCryptoMe\FitnessLab\CandidateA\CoreFailureReason;
use PayCryptoMe\FitnessLab\CandidateA\DirectFrameExecutor;
use PayCryptoMe\FitnessLab\CandidateA\EnvironmentCheck;
use PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolAssembly;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolPack;
use PayCryptoMe\FitnessLab\CandidateA\RouteRuntimeContext;
use PayCryptoMe\FitnessLab\CandidateA\RouteSpec;
use PayCryptoMe\FitnessLab\CandidateA\RouteInspectionView;
use PayCryptoMe\FitnessLab\CandidateA\SecurityTier;
use PayCryptoMe\FitnessLab\CandidateA\StepInspectionView;
use PayCryptoMe\FitnessLab\CandidateA\VerifiedFlowCatalogue;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinAssemblyInspectionView;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinNetworkDefinitions;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinProviderWiring;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinPublicAddressAssembly;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinRouteInspectionView;
use PayCryptoMe\FitnessLab\CandidateB\BitcoinStepInspectionView;
use PayCryptoMe\FitnessLab\Packs\BitcoinAdmittedRequest;
use PayCryptoMe\FitnessLab\Packs\BitcoinPublicAddressResult;
use PayCryptoMe\FitnessLab\Packs\LabBase58CheckProvider;
use PayCryptoMe\FitnessLab\Packs\LabBech32mEncoderProvider;
use PayCryptoMe\FitnessLab\Packs\LabEd25519PointProvider;
use PayCryptoMe\FitnessLab\Packs\LabHmacSha512Provider;
use PayCryptoMe\FitnessLab\Packs\LabRipemd160Provider;
use PayCryptoMe\FitnessLab\Packs\LabSecp256k1PointProvider;
use PayCryptoMe\FitnessLab\Packs\LabSegwitV0EncoderProvider;
use PayCryptoMe\FitnessLab\Packs\LabSha256Provider;
use PayCryptoMe\FitnessLab\Packs\MoneroAddressResult;
use const PayCryptoMe\FitnessLab\Packs\SECP256K1_N_BIN;
use function M05C5Lab\defaultProviderEntries;
use function PayCryptoMe\FitnessLab\Packs\bitcoinM07NetworkSchema;
use function PayCryptoMe\FitnessLab\Packs\buildBchCashAddrPack;
use function PayCryptoMe\FitnessLab\Packs\buildBitcoinM07Pack;
use function PayCryptoMe\FitnessLab\Packs\buildBitcoinM07TaprootPack;
use function PayCryptoMe\FitnessLab\Packs\buildMoneroMultiOutputPack;
use function PayCryptoMe\FitnessLab\Packs\buildMoneroPublicOnlyViolatingPack;
use function PayCryptoMe\FitnessLab\Packs\buildMoneroSensitivityLeakPack;
use function PayCryptoMe\FitnessLab\Packs\buildMoneroXmrPack;
use function PayCryptoMe\FitnessLab\Packs\defaultBchWiring;
use function PayCryptoMe\FitnessLab\Packs\defaultBitcoinM07Wiring;
use function PayCryptoMe\FitnessLab\Packs\defaultBitcoinTaprootWiring;
use function PayCryptoMe\FitnessLab\Packs\defaultMoneroWiring;

require_once __DIR__ . '/c6-lab/runtime-dispatch-models.php';
require_once __DIR__ . '/fitness-lab/protocol-core-candidate-a.php';
require_once __DIR__ . '/fitness-lab/protocol-packs-fitness.php';
require_once __DIR__ . '/fitness-lab/candidate-b-minimal-seams.php';

// Offline M05/Fitness Deliverable 3 — Candidate A vs. Candidate B vs. C6 Baseline Head-to-Head Probe.
// Covers:
//   1. Mechanical zero-protocol-symbol grep check on protocol-core-candidate-a.php
//   2. Full correctness & parity suite on Candidate A across all 4 protocol packs:
//        - Bitcoin M07 (6 routes, exact C6 parity, M02 O02/O06 78B precedence, I_L >= n, infinity, double HASH160)
//        - Bitcoin M07 + Taproot (8 routes, zero HASH160 on p2tr, 32B x-only + Bech32m)
//        - Bitcoin Cash CashAddr (2 routes, direct Bitcoin descriptor/flow reuse + CashAddr terminal)
//        - Monero XMR (6 heterogeneous routes, diamond fan-out/fan-in DAG, shared Keccak+Base58 terminal,
//          uint32 0x80000000 & 0xFFFFFFFF, torsion rejection, paymentId length, CP-09 setup & leak controls,
//          #[\SensitiveParameter] trace scan under zend.exception_ignore_args=0, and 2-output multi-port capability)
//   3. 2A inspect()/inspectRoute() parity, zero-live-provider audit, and serialization guards across all packs + Candidate B
//   4. F3 weak-caller (declare(strict_types=0)) matrix on Candidate A & Candidate B
//   5. Structural ReflectionClass @internal / visibility audit on Candidate A & Candidate B
//   6. Fair 200-sample setup & 10,000-op runtime benchmarks (C6 Baseline vs. Candidate A vs. Candidate B)

$counts = [
    'core_purity' => 0,
    'candidate_a_bitcoin_m07' => 0,
    'candidate_a_taproot' => 0,
    'candidate_a_bch' => 0,
    'candidate_a_monero' => 0,
    'candidate_a_multi_output' => 0,
    'candidate_b_parity' => 0,
    'inspection_2a' => 0,
    'f3_weak_caller' => 0,
    'hardening' => 0,
    'structural_sealing' => 0,
    'benchmarks' => 0,
];
$passed = [];

$check = static function (string $area, string $label, bool $ok) use (&$counts, &$passed): void {
    if (!$ok) {
        throw new \LogicException("[$area] Check failed: $label");
    }
    ++$counts[$area];
    $passed[] = "$area:$label";
};

$expectCore = static function (
    string $area,
    string $label,
    CoreFailureReason $expectedReason,
    callable $fn,
    ?string $expectedDetail = null,
) use ($check): CoreException {
    try {
        $fn();
    } catch (CoreException $e) {
        if ($e->reason !== $expectedReason) {
            throw new \LogicException(
                "[$area] $label expected reason '{$expectedReason->value}', got '{$e->reason->value}' (detail=" . var_export($e->detailCode, true) . ')',
            );
        }
        if ($e->getMessage() !== $expectedReason->value || $e->getCode() !== 0 || $e->getPrevious() !== null) {
            throw new \LogicException("[$area] $label violated fixed safe CoreException contract");
        }
        if ($expectedDetail !== null && $e->detailCode !== $expectedDetail) {
            throw new \LogicException(
                "[$area] $label expected detailCode '$expectedDetail', got " . var_export($e->detailCode, true),
            );
        }
        $check($area, $label, true);
        return $e;
    }
    throw new \LogicException("[$area] $label unexpectedly succeeded (expected '{$expectedReason->value}')");
};

// =========================================================================
// 1. MECHANICAL ZERO-PROTOCOL-SYMBOL AUDIT ON Candidate A Core
// =========================================================================

$coreSource = file_get_contents(__DIR__ . '/fitness-lab/protocol-core-candidate-a.php');
$check('core_purity', 'core-file-readable', is_string($coreSource) && strlen($coreSource) > 1000);
$forbiddenPattern = '/(p2pkh|p2sh|segwit|xpub|bip32|secp256k1|ed25519|monero|taproot|cashaddr|keccak|hash160|bitcoin|cryptonote|ripemd|bech32|base58|ypub|zpub|tpub|upub|vpub|p2wpkh|p2tr)/i';
$forbiddenMatches = [];
$matchCount = preg_match_all($forbiddenPattern, (string) $coreSource, $forbiddenMatches);
$check('core_purity', 'zero-protocol-symbols-in-candidate-a-core', $matchCount === 0);

// =========================================================================
// 2. CANDIDATE A — PACK 1: BITCOIN M07 (6 Routes, Exact C6 & Candidate B Parity)
// =========================================================================

$c6M07Entries = static fn (array $overrides = []): array => defaultProviderEntries(
    $overrides + [
        'sha256' => new LabC6Sha256Provider(),
        'ripemd160' => new LabC6Ripemd160Provider(),
        'hmac-sha512' => new LabC6HmacSha512Provider(),
        'public-point-operations' => new LabC6PublicPointOperationsProvider(),
        'base58check' => new LabC6Base58CheckProvider(),
        'segwit-v0-keyhash-encoder' => new LabC6SegwitV0EncoderProvider(),
    ],
);
$c6Asm = ShippedAssemblyV6::buildShipped(C5ProviderWiring::forM07($c6M07Entries()));
$c6Defs = C5NetworkDefinitions::shipped();

$candABtcAsm = ProtocolAssembly::fromPack(buildBitcoinM07Pack(), defaultBitcoinM07Wiring());
$candBBtcAsm = BitcoinPublicAddressAssembly::buildM07(BitcoinProviderWiring::defaultLabM07());

$check('candidate_a_bitcoin_m07', 'm07-supported-routes-count-6',
    count($candABtcAsm->supportedRoutes()) === 6
    && $candABtcAsm->maxSecurityTier === SecurityTier::PUBLIC_ONLY
);

// Byte-for-byte address parity across ALL 6 routes (C6 Baseline === Candidate A === Candidate B)!
foreach (['mainnet', 'testnet'] as $netId) {
    $c6Net = $c6Defs->get($netId);
    foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
        $keyText = "xpub-parity-{$netId}-{$policy}";
        $path = [0, 7];

        $c6Res = $c6Asm->derivePublic($keyText, $path, $c6Net, $policy);
        $aRes = $candABtcAsm->execute($netId, $policy, ['extendedPublicKey' => $keyText, 'relativePath' => $path]);
        $bRes = $candBBtcAsm->derivePublic($keyText, $path, $netId, $policy);

        $check('candidate_a_bitcoin_m07', "exact-parity-c6-vs-candA-{$netId}-{$policy}",
            $aRes instanceof BitcoinPublicAddressResult
            && $aRes->address === $c6Res->address
            && $aRes->network === $c6Res->network
            && $aRes->policy === $c6Res->policy
            && $aRes->relativePath === $c6Res->relativePath
        );
        $check('candidate_b_parity', "exact-parity-c6-vs-candB-{$netId}-{$policy}",
            $bRes instanceof BitcoinPublicAddressResult
            && $bRes->address === $c6Res->address
            && $bRes->network === $c6Res->network
            && $bRes->policy === $c6Res->policy
            && $bRes->relativePath === $c6Res->relativePath
        );
    }
}

// Double HASH160 verification on p2sh-p2wpkh (1 parent-fp + 2 hash160s = 3 sha256 & 3 ripemd160 calls).
$m07ShaCounter = new LabSha256Provider();
$m07RipeCounter = new LabRipemd160Provider();
$candABtcCounted = ProtocolAssembly::fromPack(
    buildBitcoinM07Pack(),
    defaultBitcoinM07Wiring(['sha256' => $m07ShaCounter, 'ripemd160' => $m07RipeCounter]),
);
$p2shRes = $candABtcCounted->execute('mainnet', 'p2sh-p2wpkh', ['extendedPublicKey' => 'ypub-double-h160', 'relativePath' => [0]]);
$check('candidate_a_bitcoin_m07', 'p2sh-p2wpkh-runs-double-hash160-plus-parent-fp',
    $p2shRes instanceof BitcoinPublicAddressResult
    && str_starts_with($p2shRes->address, 'b58:05')
    && $m07ShaCounter->callCount() === 3
    && $m07RipeCounter->callCount() === 3
);

// M02 O02/O06 78-byte binary precedence matrix on Candidate A & Candidate B!
$validPub02 = "\x02" . str_repeat("\x22", 32);
$invalidPub04 = "\x04" . str_repeat("\x22", 32);
$chain32 = str_repeat("\x33", 32);
$makeBip32 = static fn (string $verBin, int $depth, string $fp4, int $child, string $pub33): string =>
    $verBin . chr($depth) . $fp4 . pack('N', $child) . $chain32 . $pub33;

$bip32Vectors = [
    'v-77bytes' => str_repeat("\x00", 77),
    'v-depth0-bad-fp' => $makeBip32("\x04\x88\xb2\x1e", 0, "\x01\x00\x00\x00", 0, $validPub02),
    'v-unknown-ver-bad-pub' => $makeBip32("\xde\xad\xbe\xef", 3, "\x00\x00\x00\x00", 0, $invalidPub04),
    'v-tpub-bad-pub' => $makeBip32("\x04\x35\x87\xcf", 3, "\x00\x00\x00\x00", 0, $invalidPub04),
    'v-tpub-valid-pub' => $makeBip32("\x04\x35\x87\xcf", 3, "\x00\x00\x00\x00", 0, $validPub02),
    'v-ypub-valid-pub' => $makeBip32("\x04\x9d\x7c\xb2", 3, "\x00\x00\x00\x00", 0, $validPub02),
    'v-xpub-valid-pub' => $makeBip32("\x04\x88\xb2\x1e", 3, "\x00\x00\x00\x00", 0, $validPub02),
];
$b58WithVectors = new LabBase58CheckProvider(decodePayloadMap: $bip32Vectors);
$candAO06 = ProtocolAssembly::fromPack(buildBitcoinM07Pack(), defaultBitcoinM07Wiring(['base58check' => $b58WithVectors]));
$candBO06 = BitcoinPublicAddressAssembly::buildM07(BitcoinProviderWiring::forM07(
    new LabSha256Provider(),
    new LabRipemd160Provider(),
    new LabHmacSha512Provider(),
    new LabSecp256k1PointProvider(),
    $b58WithVectors,
    new LabSegwitV0EncoderProvider(),
));

$expectCore('candidate_a_bitcoin_m07', 'o06-77B-malformed', CoreFailureReason::MALFORMED_INPUT,
    static fn () => $candAO06->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'v-77bytes', 'relativePath' => [0]]));
$expectCore('candidate_a_bitcoin_m07', 'o06-stage2-depth0-bad-fp', CoreFailureReason::MALFORMED_INPUT,
    static fn () => $candAO06->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'v-depth0-bad-fp', 'relativePath' => [0]]));
$expectCore('candidate_a_bitcoin_m07', 'o06-stage3-unknown-ver-beats-bad-pub', CoreFailureReason::UNSUPPORTED_INTENT,
    static fn () => $candAO06->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'v-unknown-ver-bad-pub', 'relativePath' => [0]]), 'unsupported-version');
$expectCore('candidate_a_bitcoin_m07', 'o06-stage4a-bad-pub-beats-cross-network-intent', CoreFailureReason::MALFORMED_INPUT,
    static fn () => $candAO06->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'v-tpub-bad-pub', 'relativePath' => [0]]));
$expectCore('candidate_a_bitcoin_m07', 'o06-stage4b-cross-network-tpub-incompatible', CoreFailureReason::INCOMPATIBLE_INTENT,
    static fn () => $candAO06->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'v-tpub-valid-pub', 'relativePath' => [0]]));
$expectCore('candidate_a_bitcoin_m07', 'o06-stage4b-ypub-on-p2pkh-incompatible', CoreFailureReason::INCOMPATIBLE_INTENT,
    static fn () => $candAO06->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'v-ypub-valid-pub', 'relativePath' => [0]]));

$valid78A = $candAO06->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'v-xpub-valid-pub', 'relativePath' => [0]]);
$valid78B = $candBO06->derivePublic('v-xpub-valid-pub', [0], 'mainnet', 'p2pkh');
$check('candidate_a_bitcoin_m07', 'o06-valid-78B-succeeds-and-matches-candB',
    $valid78A instanceof BitcoinPublicAddressResult && $valid78A->address === $valid78B->address
);
$expectCore('candidate_b_parity', 'candB-o06-stage3-unknown-ver-beats-bad-pub', CoreFailureReason::UNSUPPORTED_INTENT,
    static fn () => $candBO06->derivePublic('v-unknown-ver-bad-pub', [0], 'mainnet', 'p2pkh'), 'unsupported-version');
$expectCore('candidate_b_parity', 'candB-o06-stage4a-bad-pub-beats-intent', CoreFailureReason::MALFORMED_INPUT,
    static fn () => $candBO06->derivePublic('v-tpub-bad-pub', [0], 'mainnet', 'p2pkh'));

// BIP-32 I_L >= n guard (0 ECC calls) & infinity guard (0 SHA256 calls before finite confirmed)!
$ilEcc = new LabSecp256k1PointProvider();
$ilHmac = new LabHmacSha512Provider(badReturn: SECP256K1_N_BIN . str_repeat("\x55", 32));
$ilAsm = ProtocolAssembly::fromPack(buildBitcoinM07Pack(), defaultBitcoinM07Wiring([
    'hmac-sha512' => $ilHmac,
    'secp256k1-point-ops' => $ilEcc,
]));
$expectCore('candidate_a_bitcoin_m07', 'il-ge-n-derivation-rejected-pre-ecc', CoreFailureReason::DERIVATION_REJECTED,
    static fn () => $ilAsm->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'xpub-il-n', 'relativePath' => [0]]), 'invalid-child');
$check('candidate_a_bitcoin_m07', 'il-ge-n-zero-ecc-calls', $ilEcc->addScalarCallCount() === 0);

$infEcc = new LabSecp256k1PointProvider(returnInfinityOnCall: 1);
$infSha = new LabSha256Provider(failOnCall: 1);
$infAsm = ProtocolAssembly::fromPack(buildBitcoinM07Pack(), defaultBitcoinM07Wiring([
    'secp256k1-point-ops' => $infEcc,
    'sha256' => $infSha,
]));
$expectCore('candidate_a_bitcoin_m07', 'infinity-derivation-rejected-before-sha256', CoreFailureReason::DERIVATION_REJECTED,
    static fn () => $infAsm->execute('mainnet', 'p2pkh', ['extendedPublicKey' => 'xpub-inf', 'relativePath' => [0]]), 'invalid-child');
$check('candidate_a_bitcoin_m07', 'infinity-zero-sha256-calls', $infEcc->addScalarCallCount() === 1 && $infSha->callCount() === 0);

// =========================================================================
// 3. CANDIDATE A — PACK 2: BITCOIN M07 + TAPROOT (8 Routes, ZERO HASH160 on p2tr)
// =========================================================================

$trSha = new LabSha256Provider();
$trRipe = new LabRipemd160Provider();
$trEcc = new LabSecp256k1PointProvider();
$candATaproot = ProtocolAssembly::fromPack(
    buildBitcoinM07TaprootPack(),
    defaultBitcoinTaprootWiring([
        'sha256' => $trSha,
        'ripemd160' => $trRipe,
        'secp256k1-point-ops' => $trEcc,
    ]),
);
$candBTaproot = BitcoinPublicAddressAssembly::buildM07WithTaproot(BitcoinProviderWiring::defaultLabTaproot());

$check('candidate_a_taproot', 'taproot-pack-has-8-routes', count($candATaproot->supportedRoutes()) === 8);
$trMain = $candATaproot->execute('mainnet', 'p2tr', ['extendedPublicKey' => 'xpub-taproot-main', 'relativePath' => [0, 0]]);
$trMainB = $candBTaproot->derivePublic('xpub-taproot-main', [0, 0], 'mainnet', 'p2tr');
$check('candidate_a_taproot', 'p2tr-mainnet-bech32m-32B-xonly-and-candB-parity',
    $trMain instanceof BitcoinPublicAddressResult
    && str_starts_with($trMain->address, 'bc1p')
    && strlen($trMain->address) === (4 + 64) // 'bc1p' + 32B hex (64 chars)
    && $trMain->address === $trMainB->address
    && $trEcc->tweakCallCount() === 1
    // Exactly 1 ripemd160 call (CKD immediate parent fingerprint) — ZERO HASH160 in Taproot output path!
    && $trRipe->callCount() === 1
);
$trTest = $candATaproot->execute('testnet', 'p2tr', ['extendedPublicKey' => 'tpub-taproot-test', 'relativePath' => [0]]);
$check('candidate_a_taproot', 'p2tr-testnet-tb1p-prefix',
    $trTest instanceof BitcoinPublicAddressResult && str_starts_with($trTest->address, 'tb1p')
);
$trRouteView = $candATaproot->inspectRoute('mainnet/p2tr');
$trCaps = array_map(static fn ($s): string => $s->capability, $trRouteView->steps);
$check('candidate_a_taproot', 'p2tr-plan-has-5-steps-and-zero-hash160-steps',
    $trRouteView->stepCount === 5
    && $trCaps === ['extended-public-key-admission', 'ckd-public-path', 'taproot-output-key', 'bech32m-v1-encode', 'public-address-result']
    && !in_array('ripemd160', $trCaps, true)
);

// Taproot tweak infinity -> DERIVATION_REJECTED!
$trInfAsm = ProtocolAssembly::fromPack(
    buildBitcoinM07TaprootPack(),
    defaultBitcoinTaprootWiring(['secp256k1-point-ops' => new LabSecp256k1PointProvider(returnInfinityOnTweak: true)]),
);
$expectCore('candidate_a_taproot', 'p2tr-tweak-infinity-rejected', CoreFailureReason::DERIVATION_REJECTED,
    static fn () => $trInfAsm->execute('mainnet', 'p2tr', ['extendedPublicKey' => 'xpub-tr-inf', 'relativePath' => [0]]),
    'taproot-point-infinity');

// =========================================================================
// 4. CANDIDATE A — PACK 3: BITCOIN CASH CASHADDR (2 Routes, Direct Reuse)
// =========================================================================

$candABch = ProtocolAssembly::fromPack(buildBchCashAddrPack(), defaultBchWiring());
$check('candidate_a_bch', 'bch-pack-has-2-routes', count($candABch->supportedRoutes()) === 2);
$bchMain = $candABch->execute('bch-mainnet', 'cashaddr-p2pkh', ['extendedPublicKey' => 'xpub-bch-main', 'relativePath' => [0, 1]]);
$bchTest = $candABch->execute('bch-testnet', 'cashaddr-p2pkh', ['extendedPublicKey' => 'tpub-bch-test', 'relativePath' => [0, 1]]);
$check('candidate_a_bch', 'bch-mainnet-cashaddr-prefix-bitcoincash',
    $bchMain instanceof BitcoinPublicAddressResult
    && str_starts_with($bchMain->address, 'bitcoincash:q00')
    && $bchMain->network === 'bch-mainnet'
    && $bchMain->policy === 'cashaddr-p2pkh'
);
$check('candidate_a_bch', 'bch-testnet-cashaddr-prefix-bchtest',
    $bchTest instanceof BitcoinPublicAddressResult
    && str_starts_with($bchTest->address, 'bchtest:q00')
    && $bchTest->network === 'bch-testnet'
);

// =========================================================================
// 5. CANDIDATE A — PACK 4: MONERO XMR (6 Heterogeneous Routes, DAG, CP-09)
// =========================================================================

$candAMonero = ProtocolAssembly::fromPack(buildMoneroXmrPack(), defaultMoneroWiring());
$check('candidate_a_monero', 'monero-pack-has-6-heterogeneous-routes-view-only',
    count($candAMonero->supportedRoutes()) === 6
    && $candAMonero->maxSecurityTier === SecurityTier::VIEW_ONLY
);

$spendKey32 = str_repeat("\x41", 32);
$viewPub32 = str_repeat("\x42", 32);
$privView32 = str_repeat("\x7a", 32);
$paymentId8 = "\xde\xad\xbe\xef\x01\x02\x03\x04";

// 5.1 Standard, Integrated, and Subaddress on both mainnet and stagenet!
$xmrStdMain = $candAMonero->execute('xmr-mainnet', 'standard', ['publicSpendKey' => $spendKey32, 'publicViewKey' => $viewPub32]);
$xmrStdStage = $candAMonero->execute('xmr-stagenet', 'standard', ['publicSpendKey' => $spendKey32, 'publicViewKey' => $viewPub32]);
$check('candidate_a_monero', 'standard-mainnet-and-stagenet-distinct-prefixes',
    $xmrStdMain instanceof MoneroAddressResult && str_starts_with($xmrStdMain->address, 'xmr58:12')
    && $xmrStdStage instanceof MoneroAddressResult && str_starts_with($xmrStdStage->address, 'xmr58:18')
);

$xmrIntMain = $candAMonero->execute('xmr-mainnet', 'integrated', [
    'publicSpendKey' => $spendKey32,
    'publicViewKey' => $viewPub32,
    'paymentId' => $paymentId8,
]);
$xmrIntStage = $candAMonero->execute('xmr-stagenet', 'integrated', [
    'publicSpendKey' => $spendKey32,
    'publicViewKey' => $viewPub32,
    'paymentId' => $paymentId8,
]);
$check('candidate_a_monero', 'integrated-mainnet-and-stagenet-include-8B-paymentId',
    $xmrIntMain instanceof MoneroAddressResult
    && str_starts_with($xmrIntMain->address, 'xmr58:13')
    && $xmrIntMain->paymentIdHex === bin2hex($paymentId8)
    && $xmrIntStage instanceof MoneroAddressResult
    && str_starts_with($xmrIntStage->address, 'xmr58:19')
);

// 5.2 Subaddress diamond DAG with uint32 high-bit indices 0x80000000 (2^31) and 0xFFFFFFFF!
$xmrSubHigh = $candAMonero->execute('xmr-mainnet', 'subaddress', [
    'privateViewKey' => $privView32,
    'publicSpendKey' => $spendKey32,
    'major' => 0x80000000,
    'minor' => 0xFFFFFFFF,
]);
$xmrSubStage = $candAMonero->execute('xmr-stagenet', 'subaddress', [
    'privateViewKey' => $privView32,
    'publicSpendKey' => $spendKey32,
    'major' => 1,
    'minor' => 2,
]);
$check('candidate_a_monero', 'subaddress-uint32-0x80000000-and-0xFFFFFFFF-succeed',
    $xmrSubHigh instanceof MoneroAddressResult
    && str_starts_with($xmrSubHigh->address, 'xmr58:2a')
    && $xmrSubHigh->major === 0x80000000
    && $xmrSubHigh->minor === 0xFFFFFFFF
    && $xmrSubStage instanceof MoneroAddressResult
    && str_starts_with($xmrSubStage->address, 'xmr58:24')
);

// 5.3 uint32 bounds rejection (-1 and 2^32 = 0x100000000).
$expectCore('candidate_a_monero', 'subaddress-major-negative-rejected', CoreFailureReason::BOUNDS_EXCEEDED,
    static fn () => $candAMonero->execute('xmr-mainnet', 'subaddress', [
        'privateViewKey' => $privView32,
        'publicSpendKey' => $spendKey32,
        'major' => -1,
        'minor' => 0,
    ]), 'uint32-bounds');
$expectCore('candidate_a_monero', 'subaddress-major-2pow32-rejected', CoreFailureReason::BOUNDS_EXCEEDED,
    static fn () => $candAMonero->execute('xmr-mainnet', 'subaddress', [
        'privateViewKey' => $privView32,
        'publicSpendKey' => $spendKey32,
        'major' => 0x100000000,
        'minor' => 0,
    ]), 'uint32-bounds');

// 5.4 Ed25519 small-order torsion point rejection!
foreach ([str_repeat("\x00", 32), "\x01" . str_repeat("\x00", 31), "\xec" . str_repeat("\xff", 31)] as $idx => $torsionPt) {
    $expectCore('candidate_a_monero', "ed25519-torsion-point-rejected-{$idx}", CoreFailureReason::MALFORMED_INPUT,
        static fn () => $candAMonero->execute('xmr-mainnet', 'standard', [
            'publicSpendKey' => $torsionPt,
            'publicViewKey' => $viewPub32,
        ]), 'ed25519-torsion-point');
}

// 5.5 Invalid paymentId lengths (7B and 9B) rejected!
foreach ([str_repeat("\xaa", 7), str_repeat("\xaa", 9)] as $badPid) {
    $len = strlen($badPid);
    $expectCore('candidate_a_monero', "integrated-paymentId-{$len}B-rejected", CoreFailureReason::MALFORMED_INPUT,
        static fn () => $candAMonero->execute('xmr-mainnet', 'integrated', [
            'publicSpendKey' => $spendKey32,
            'publicViewKey' => $viewPub32,
            'paymentId' => $badPid,
        ]));
}

// 5.6 Negative CP-09 setup controls!
$expectCore('candidate_a_monero', 'cp09-view-only-in-public-only-assembly-rejected', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolAssembly::fromPack(buildMoneroPublicOnlyViolatingPack(), defaultMoneroWiring()),
    'security-tier-violation');
$expectCore('candidate_a_monero', 'cp09-raw-privateViewKey-wired-to-payload-rejected', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolAssembly::fromPack(buildMoneroSensitivityLeakPack(), defaultMoneroWiring()),
    'sensitivity-leak');

// 5.7 #[\SensitiveParameter] stack-trace & raw getTrace()[*]['args'] redaction under zend.exception_ignore_args=0!
$secretSentinelA = 'XMR_PRIV_VIEW_KEY_SECRET_32B_AAA';
$secretSentinelB = 'XMR_PUB_SPEND_KEY_SECRET_32B_BBB';
$faultEd = new LabEd25519PointProvider(faultOnScalarMult: true);
$faultMoneroAsm = ProtocolAssembly::fromPack(buildMoneroXmrPack(), defaultMoneroWiring(['ed25519-point-ops' => $faultEd]));
$traceEx = $expectCore('candidate_a_monero', 'subaddress-provider-fault-normalized', CoreFailureReason::PROVIDER_FAILURE,
    static fn () => $faultMoneroAsm->execute('xmr-mainnet', 'subaddress', [
        'privateViewKey' => $secretSentinelA,
        'publicSpendKey' => $secretSentinelB,
        'major' => 2,
        'minor' => 9,
    ]));
$traceDump = $traceEx->getMessage() . "\n" . $traceEx->getTraceAsString();
$scanArgsForLeak = static function (mixed $val, array $needles) use (&$scanArgsForLeak): bool {
    if (is_string($val)) {
        foreach ($needles as $needle) {
            if (str_contains($val, $needle)) {
                return true;
            }
        }
        return false;
    }
    if (is_array($val)) {
        foreach ($val as $k => $v) {
            if ((is_string($k) && $scanArgsForLeak($k, $needles)) || $scanArgsForLeak($v, $needles)) {
                return true;
            }
        }
    }
    return false;
};
$needles = [$secretSentinelA, $secretSentinelB, 'vendor-ed25519-mult-failure'];
$leakedInString = $scanArgsForLeak($traceDump, $needles);
$leakedInArgs = $scanArgsForLeak($traceEx->getTrace(), $needles);
$check('candidate_a_monero', 'cp09-sensitive-parameter-zero-leak-in-trace-and-raw-args',
    !$leakedInString && !$leakedInArgs
);

// =========================================================================
// 6. MULTI-OUTPUT CAPABILITY TEST (2 Output Ports on One Step)
// =========================================================================

$multiOutAsm = ProtocolAssembly::fromPack(buildMoneroMultiOutputPack(), defaultMoneroWiring());
$multiOutRes = $multiOutAsm->execute('xmr-mainnet', 'subaddress', [
    'privateViewKey' => $privView32,
    'publicSpendKey' => $spendKey32,
    'major' => 0x80000000,
    'minor' => 0xFFFFFFFF,
]);
$multiOutView = $multiOutAsm->inspectRoute('xmr-mainnet/subaddress');
$check('candidate_a_multi_output', '2-output-capability-produces-identical-subaddress-as-diamond-dag',
    $multiOutRes instanceof MoneroAddressResult
    && $multiOutRes->address === $xmrSubHigh->address
);
$check('candidate_a_multi_output', '2-output-capability-reflected-in-2A-inspect',
    $multiOutView->stepCount === 5
    && $multiOutView->steps[1]->capability === 'monero-subaddress-keypair'
    && $multiOutView->steps[1]->outputs === ['spendPubKey', 'viewPubKey']
    && $multiOutView->steps[1]->clearsSensitivity === true
);

// =========================================================================
// 7. 2A INSPECTION PARITY, ZERO-LIVE-PROVIDER AUDIT & SERIALIZATION GUARDS
// =========================================================================

$assertNoLiveProviderObjects = static function (mixed $val, array $providerInterfaces) use (&$assertNoLiveProviderObjects): bool {
    if (is_array($val)) {
        foreach ($val as $v) {
            if (!$assertNoLiveProviderObjects($v, $providerInterfaces)) {
                return false;
            }
        }
        return true;
    }
    if (is_object($val)) {
        if ($val instanceof \Closure) {
            return false;
        }
        foreach ($providerInterfaces as $iface) {
            if ($val instanceof $iface) {
                return false;
            }
        }
        $ref = new \ReflectionObject($val);
        foreach ($ref->getProperties() as $prop) {
            if (!$assertNoLiveProviderObjects($prop->getValue($val), $providerInterfaces)) {
                return false;
            }
        }
    }
    return true;
};

$providerIfaces = [
    Packs\Sha256Provider::class,
    Packs\Ripemd160Provider::class,
    Packs\HmacSha512Provider::class,
    Packs\Secp256k1PointProvider::class,
    Packs\Base58CheckProvider::class,
    Packs\SegwitV0EncoderProvider::class,
    Packs\Bech32mEncoderProvider::class,
    Packs\CashAddrEncoderProvider::class,
    Packs\Keccak256Provider::class,
    Packs\Ed25519PointProvider::class,
    Packs\MoneroBase58Provider::class,
];

$allPacksAssemblies = [
    'bitcoin-m07' => [$candABtcAsm, 6],
    'bitcoin-taproot' => [$candATaproot, 8],
    'bch-cashaddr' => [$candABch, 2],
    'monero-xmr' => [$candAMonero, 6],
];
foreach ($allPacksAssemblies as $packLabel => [$asm, $expectedRouteCount]) {
    $view = $asm->inspect();
    $check('inspection_2a', "candA-{$packLabel}-inspect-dto-complete",
        $view instanceof AssemblyInspectionView
        && count($view->routes) === $expectedRouteCount
        && count($view->supportedRoutes) === $expectedRouteCount
        && $view->providerBindings !== []
        && $assertNoLiveProviderObjects($view, $providerIfaces)
    );
    $firstRouteKey = $view->supportedRoutes[0];
    $rView = $asm->inspectRoute($firstRouteKey);
    $check('inspection_2a', "candA-{$packLabel}-inspectRoute-matches-inspect",
        $rView instanceof RouteInspectionView
        && $rView == $view->routes[$firstRouteKey]
    );
    // Serialization disabled on Assembly and Inspection DTO!
    $serBlocked = false;
    try {
        serialize($view);
    } catch (\BadMethodCallException) {
        $serBlocked = true;
    }
    $check('inspection_2a', "candA-{$packLabel}-inspect-serialization-disabled", $serBlocked);
}

$candBView = $candBBtcAsm->inspect();
$check('inspection_2a', 'candB-inspect-dto-complete-and-zero-live-providers',
    $candBView instanceof BitcoinAssemblyInspectionView
    && count($candBView->routes) === 6
    && $candBBtcAsm->inspectRoute('mainnet/p2pkh') instanceof BitcoinRouteInspectionView
    && $assertNoLiveProviderObjects($candBView, $providerIfaces)
);

// =========================================================================
// 8. F3 WEAK-CALLER (declare(strict_types=0)) MATRIX (ZERO eval())
// =========================================================================

$weak = require __DIR__ . '/fitness-lab/weak-caller-fitness.php';
$check('f3_weak_caller', 'weak-caller-canaries-active',
    ($weak['proveWeakInt'])('42') === 42
    && ($weak['proveWeakStr'])(123) === '123'
    && ($weak['proveWeakBool'])(1) === true
);

$stringableMainnet = new class implements \Stringable {
    public function __toString(): string { return 'mainnet'; }
};
$stringablePolicy = new class implements \Stringable {
    public function __toString(): string { return 'p2pkh'; }
};
$stringableRoute = new class implements \Stringable {
    public function __toString(): string { return 'mainnet/p2pkh'; }
};
$stringableKey = new class implements \Stringable {
    public function __toString(): string { return 'xpub-weak-stringable'; }
};

// Candidate A weak-caller rejections:
$expectCore('f3_weak_caller', 'candA-execute-rejects-Stringable-network', CoreFailureReason::MALFORMED_INPUT,
    static fn () => ($weak['candidateAExecute'])($candABtcAsm, $stringableMainnet, 'p2pkh', ['extendedPublicKey' => 'xpub-1', 'relativePath' => [0]]));
$expectCore('f3_weak_caller', 'candA-execute-rejects-Stringable-policy', CoreFailureReason::MALFORMED_INPUT,
    static fn () => ($weak['candidateAExecute'])($candABtcAsm, 'mainnet', $stringablePolicy, ['extendedPublicKey' => 'xpub-1', 'relativePath' => [0]]));
$expectCore('f3_weak_caller', 'candA-execute-rejects-numeric-string-path-coord', CoreFailureReason::BOUNDS_EXCEEDED,
    static fn () => ($weak['candidateAExecute'])($candABtcAsm, 'mainnet', 'p2pkh', ['extendedPublicKey' => 'xpub-1', 'relativePath' => ['0']]));
$expectCore('f3_weak_caller', 'candA-execute-rejects-Stringable-xpub', CoreFailureReason::MALFORMED_INPUT,
    static fn () => ($weak['candidateAExecute'])($candABtcAsm, 'mainnet', 'p2pkh', ['extendedPublicKey' => $stringableKey, 'relativePath' => [0]]));
$expectCore('f3_weak_caller', 'candA-inspectRoute-rejects-Stringable-routeKey', CoreFailureReason::MALFORMED_INPUT,
    static fn () => ($weak['candidateAInspectRoute'])($candABtcAsm, $stringableRoute));
$expectCore('f3_weak_caller', 'candA-wiring-get-rejects-Stringable-contract', CoreFailureReason::MALFORMED_INPUT,
    static fn () => ($weak['candidateAWiringGet'])(defaultBitcoinM07Wiring(), new class implements \Stringable {
        public function __toString(): string { return 'sha256'; }
    }));
$expectCore('f3_weak_caller', 'candA-limits-rejects-numeric-string', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ($weak['candidateALimitsFromValues'])('32', 64, 128, 512, 16), 'invalid-assembly-limit');
$expectCore('f3_weak_caller', 'candA-network-rejects-Stringable-id', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ($weak['candidateANetworkFromSchema'])(bitcoinM07NetworkSchema(), $stringableMainnet, ['p2pkhVersion' => '00', 'p2shVersion' => '05', 'segwitHrp' => 'bc']), 'invalid-network-identifier');

// Candidate B weak-caller rejections:
$expectCore('f3_weak_caller', 'candB-derivePublic-rejects-Stringable-network', CoreFailureReason::MALFORMED_INPUT,
    static fn () => ($weak['candidateBDerivePublic'])($candBBtcAsm, 'xpub-1', [0], $stringableMainnet, 'p2pkh'));
$expectCore('f3_weak_caller', 'candB-derivePublic-rejects-numeric-string-coord', CoreFailureReason::BOUNDS_EXCEEDED,
    static fn () => ($weak['candidateBDerivePublic'])($candBBtcAsm, 'xpub-1', ['0'], 'mainnet', 'p2pkh'));
$expectCore('f3_weak_caller', 'candB-inspectRoute-rejects-Stringable-routeKey', CoreFailureReason::MALFORMED_INPUT,
    static fn () => ($weak['candidateBInspectRoute'])($candBBtcAsm, $stringableRoute));

// =========================================================================
// 8B. Issue #70 & PR #72 Symmetric Hardening Regressions (#1, #2, #3, #4, #5b, #7, NB2, NB4)
// =========================================================================

$hArea = 'hardening';
$zeroWarnings = static function (string $label, callable $fn) use ($hArea, $check): mixed {
    $warnings = [];
    set_error_handler(static function (int $errno, string $errstr) use (&$warnings): bool {
        $warnings[] = "$errno:$errstr";
        return true;
    });
    try {
        $out = $fn();
    } finally {
        restore_error_handler();
    }
    $check($hArea, 'zero-php-warnings-' . $label, $warnings === []);
    return $out;
};

$assertTraceCleanFor = static function (CoreException $e, array $needles, string $label) use ($check, $hArea): void {
    $json = json_encode($e->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
    $str = $e->getTraceAsString();
    $leak = false;
    $scan = static function (mixed $val, array &$seen) use (&$scan, $needles, &$leak): void {
        if ($leak) {
            return;
        }
        if (is_string($val)) {
            foreach ($needles as $n) {
                if (str_contains($val, $n) || str_contains($val, substr($n, 0, 14))) {
                    $leak = true;
                    return;
                }
            }
            return;
        }
        if (is_array($val) || is_object($val)) {
            if (is_object($val)) {
                $oid = spl_object_id($val);
                if (isset($seen[$oid])) {
                    return;
                }
                $seen[$oid] = true;
                $val = (array) $val;
            }
            foreach ($val as $k => $v) {
                if (is_string($k)) {
                    $scan($k, $seen);
                }
                $scan($v, $seen);
            }
        }
    };
    $seen = [];
    $scan($e->getTrace(), $seen);
    $strLeak = false;
    foreach ($needles as $n) {
        if (($json !== false && str_contains($json, $n)) || str_contains($str, $n) || str_contains($str, substr($n, 0, 14))) {
            $strLeak = true;
            break;
        }
    }
    $check($hArea, $label, !$leak && !$strLeak);
};

// --- #1 / #4: Strict $targets validation, identifier profile, and duplicate fail-fast ---
$hardCatalogue = VerifiedFlowCatalogue::fromPack(buildBitcoinM07Pack());
$hardWiring = defaultBitcoinM07Wiring();
$hardBind = static function (array $targets) use ($hardCatalogue, $hardWiring): BoundRoute {
    $spec = new RouteSpec('mainnet', 'p2pkh', 'public-address', 'public-address', $targets);
    $budget = 0;
    return BoundRoute::fromVerifiedCatalogue($hardCatalogue, $spec, $hardWiring, AssemblyLimits::defaultLimits(), $budget);
};
$normTargetsA = (new \ReflectionClass(BoundRoute::class))->getMethod('normalizeTargets');
$normTargetsB = (new \ReflectionClass(BitcoinPublicAddressAssembly::class))->getMethod('normalizeTargets');

$badTargetsMatrix = [
    'non-array-entry' => ['bad'],
    'missing-at' => [['composition' => 'p2pkh-address']],
    'missing-composition' => [['at' => ['encode']]],
    'null-at' => [['at' => null, 'composition' => 'p2pkh-address']],
    'null-composition' => [['at' => ['encode'], 'composition' => null]],
    'scalar-at' => [['at' => 'encode', 'composition' => 'p2pkh-address']],
    'empty-at' => [['at' => [], 'composition' => 'p2pkh-address']],
    'assoc-at' => [['at' => ['seg' => 'encode'], 'composition' => 'p2pkh-address']],
    'int-segment' => [['at' => [7], 'composition' => 'p2pkh-address']],
    'array-segment' => [['at' => [['x']], 'composition' => 'p2pkh-address']],
    'object-segment' => [['at' => [new \stdClass()], 'composition' => 'p2pkh-address']],
    'empty-composition' => [['at' => ['encode'], 'composition' => '']],
    'int-composition' => [['at' => ['encode'], 'composition' => 5]],
    'extra-entry-key' => [['at' => ['encode'], 'composition' => 'p2pkh-address', 'extra' => true]],
    'assoc-outer-targets' => ['x' => ['at' => ['encode'], 'composition' => 'p2pkh-address']],
    'space-in-at' => [['at' => ['a b'], 'composition' => 'p2pkh-address']],
    'slash-in-at' => [['at' => ['bad/comp'], 'composition' => 'p2pkh-address']],
    'nul-in-at' => [['at' => ["bad\0seg"], 'composition' => 'p2pkh-address']],
    'utf8-in-at' => [['at' => ["\xff"], 'composition' => 'p2pkh-address']],
    'bad-comp-id' => [['at' => ['encode'], 'composition' => 'bad/comp']],
    'bad-utf8-comp' => [['at' => ['encode'], 'composition' => "\xff"]],
];
$zeroWarnings('targets-malformed-matrix', static function () use ($badTargetsMatrix, $expectCore, $hArea, $hardBind, $normTargetsA, $normTargetsB): void {
    foreach ($badTargetsMatrix as $tLabel => $badT) {
        $expectCore($hArea, "h1-candA-boundRoute-rejects-$tLabel", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $hardBind($badT));
        $expectCore($hArea, "h1-candA-normalizeTargets-rejects-$tLabel", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $normTargetsA->invoke(null, $badT));
        $expectCore($hArea, "h1-candB-normalizeTargets-rejects-$tLabel", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $normTargetsB->invoke(null, $badT));
    }
    foreach (['not-array', 123, new \stdClass()] as $idx => $nonArrTargets) {
        $expectCore($hArea, "h1-candA-normalizeTargets-nonarray-$idx", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $normTargetsA->invoke(null, $nonArrTargets));
        $expectCore($hArea, "h1-candB-normalizeTargets-nonarray-$idx", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $normTargetsB->invoke(null, $nonArrTargets));
    }
});
$packWithTargets = static function (array $targets): ProtocolPack {
    $base = buildBitcoinM07Pack();
    $specs = $base->routeSpecs;
    $specs[0] = new RouteSpec($specs[0]->networkId, $specs[0]->policy, $specs[0]->rootFlow, $specs[0]->expectedBodyContract, $targets, $specs[0]->entryAdapter, $specs[0]->resultAdapter);
    return new ProtocolPack(
        $base->protocolId, $base->revisionId, $base->maxSecurityTier, $base->networkSchema, $base->networks,
        $base->capabilities, $base->contracts, $base->projections, $base->flows, $specs, $base->requiredProviderContracts, $base->preludeLabel,
    );
};
foreach (['extra-key' => [['at' => ['encode'], 'composition' => 'p2pkh-address', 'x' => 1]], 'bad-seg' => [['at' => ['a/b'], 'composition' => 'p2pkh-address']]] as $lbl => $bt) {
    $expectCore($hArea, "h1-fromPack-public-rejects-$lbl", CoreFailureReason::INVALID_DEFINITION,
        static fn () => ProtocolAssembly::fromPack($packWithTargets($bt), defaultBitcoinM07Wiring()));
}
foreach ([
    'ok-then-alt' => [['at' => ['encode'], 'composition' => 'p2pkh-address'], ['at' => ['encode'], 'composition' => 'native-witness-address']],
    'alt-then-ok' => [['at' => ['encode'], 'composition' => 'native-witness-address'], ['at' => ['encode'], 'composition' => 'p2pkh-address']],
] as $dLbl => $dupT) {
    $dupBudget = 4;
    $expectCore($hArea, "h4-candA-duplicate-failfast-$dLbl", CoreFailureReason::INVALID_DEFINITION,
        static function () use ($hardCatalogue, $hardWiring, $dupT, &$dupBudget): void {
            $spec = new RouteSpec('mainnet', 'p2pkh', 'public-address', 'public-address', $dupT);
            BoundRoute::fromVerifiedCatalogue($hardCatalogue, $spec, $hardWiring, AssemblyLimits::defaultLimits(), $dupBudget);
        }, 'duplicate-occurrence-binding');
    $check($hArea, "h4-candA-duplicate-budget-unchanged-$dLbl", $dupBudget === 4);
    $expectCore($hArea, "h4-candB-duplicate-failfast-$dLbl", CoreFailureReason::INVALID_DEFINITION,
        static fn () => $normTargetsB->invoke(null, $dupT));
}
$validTargetRoute = $hardBind([['at' => ['encode'], 'composition' => 'p2pkh-address']]);
$check($hArea, 'h1-valid-occurrence-target-control-succeeds', count($validTargetRoute->nodes) === 7);

// --- #2: Budget counter negative rejection, atomic rollback on failure, PHP_INT_MAX overflow safety ---
foreach ([-100, -1] as $negVal) {
    $negB = $negVal;
    $expectCore($hArea, "h2-negative-budget-$negVal-malformed-input", CoreFailureReason::MALFORMED_INPUT,
        static function () use ($hardCatalogue, $hardWiring, &$negB): void {
            $spec = new RouteSpec('mainnet', 'p2pkh', 'public-address', 'public-address', [['at' => ['encode'], 'composition' => 'p2pkh-address']]);
            BoundRoute::fromVerifiedCatalogue($hardCatalogue, $spec, $hardWiring, AssemblyLimits::defaultLimits(), $negB);
        }, 'negative-total-budget');
    $check($hArea, "h2-negative-budget-$negVal-unchanged", $negB === $negVal);
}
$rbWalkLimits = AssemblyLimits::fromValues(32, 64, 10, 10, 16);
$rbWalkB = 5;
$rbSpec = new RouteSpec('mainnet', 'p2pkh', 'public-address', 'public-address', [['at' => ['encode'], 'composition' => 'p2pkh-address']]);
$expectCore($hArea, 'h2-walk-limit-failure-owned', CoreFailureReason::INVALID_DEFINITION,
    static function () use ($hardCatalogue, $hardWiring, $rbSpec, $rbWalkLimits, &$rbWalkB): void {
        BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $hardWiring, $rbWalkLimits, $rbWalkB);
    }, 'resource-limit-exceeded');
$check($hArea, 'h2-walk-limit-failure-budget-rollback-stays-5', $rbWalkB === 5);

$rbUnusedB = 3;
$unusedSpec = new RouteSpec('mainnet', 'p2pkh', 'public-address', 'public-address', [
    ['at' => ['encode'], 'composition' => 'p2pkh-address'],
    ['at' => ['nonexistent'], 'composition' => 'p2pkh-address'],
]);
$expectCore($hArea, 'h2-post-walk-expansion-failure-owned', CoreFailureReason::INVALID_DEFINITION,
    static function () use ($hardCatalogue, $hardWiring, $unusedSpec, &$rbUnusedB): void {
        BoundRoute::fromVerifiedCatalogue($hardCatalogue, $unusedSpec, $hardWiring, AssemblyLimits::defaultLimits(), $rbUnusedB);
    });
$check($hArea, 'h2-post-walk-expansion-failure-budget-rollback', $rbUnusedB === 3);

$partialWiring = GenericProviderWiring::fromMap(['sha256' => new LabSha256Provider()], ['sha256' => Packs\Sha256Provider::class]);
$rbWiringB = 7;
$expectCore($hArea, 'h2-post-walk-provider-check-failure-owned', CoreFailureReason::INVALID_DEFINITION,
    static function () use ($hardCatalogue, $partialWiring, $rbSpec, &$rbWiringB): void {
        BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $partialWiring, AssemblyLimits::defaultLimits(), $rbWiringB);
    }, 'unknown-provider-contract');
$check($hArea, 'h2-post-walk-provider-check-failure-budget-rollback-stays-7', $rbWiringB === 7);

$accB = 0;
$rAcc1 = BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $hardWiring, AssemblyLimits::defaultLimits(), $accB);
$countAfter1 = $accB;
$rAcc2 = BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $hardWiring, AssemblyLimits::defaultLimits(), $accB);
$check($hArea, 'h2-successful-routes-accumulate-exact-node-budget',
    $countAfter1 === count($rAcc1->nodes) && $accB === 2 * count($rAcc2->nodes) && $countAfter1 > 0);

// Cached template branch atomic budget rejection on a second route sharing the template.
$exactNodeCount = count($rAcc1->nodes);
$cachedLimits = AssemblyLimits::fromValues(32, 64, $exactNodeCount, $exactNodeCount, 16);
$vcCache = [];
$tcCache = [];
$bFirst = 0;
BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $hardWiring, $cachedLimits, $bFirst, $vcCache, $tcCache);
$bCacheSecond = $bFirst;
$specTestnetSameTemplate = new RouteSpec('testnet', 'p2pkh', 'public-address', 'public-address', [['at' => ['encode'], 'composition' => 'p2pkh-address']]);
$expectCore($hArea, 'h2-cached-branch-budget-overflow-owned', CoreFailureReason::INVALID_DEFINITION,
    static function () use ($hardCatalogue, $specTestnetSameTemplate, $hardWiring, $cachedLimits, &$bCacheSecond, $vcCache, $tcCache): void {
        BoundRoute::fromVerifiedCatalogue($hardCatalogue, $specTestnetSameTemplate, $hardWiring, $cachedLimits, $bCacheSecond, $vcCache, $tcCache);
    }, 'resource-limit-exceeded');
$check($hArea, 'h2-cached-branch-budget-rollback-unchanged', $bCacheSecond === $exactNodeCount && $bFirst === $exactNodeCount);

$maxIntLimits = AssemblyLimits::fromValues(32, 64, 128, PHP_INT_MAX, 16);
foreach ([PHP_INT_MAX - 1, PHP_INT_MAX] as $startVal) {
    $bUncached = $startVal;
    for ($callIdx = 1; $callIdx <= 2; ++$callIdx) {
        $expectCore($hArea, "h2-overflow-uncached-$startVal-call$callIdx-owned-no-TypeError", CoreFailureReason::INVALID_DEFINITION,
            static function () use ($hardCatalogue, $rbSpec, $hardWiring, $maxIntLimits, &$bUncached): void {
                BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $hardWiring, $maxIntLimits, $bUncached);
            }, 'resource-limit-exceeded');
        $check($hArea, "h2-overflow-uncached-$startVal-call$callIdx-budget-stays-int", is_int($bUncached) && $bUncached === $startVal);
    }
    $bCached = $startVal;
    $vc2 = [];
    $tc2 = [];
    $bWarm = 0;
    BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $hardWiring, $maxIntLimits, $bWarm, $vc2, $tc2);
    for ($callIdx = 1; $callIdx <= 2; ++$callIdx) {
        $expectCore($hArea, "h2-overflow-cached-$startVal-call$callIdx-owned-no-TypeError", CoreFailureReason::INVALID_DEFINITION,
            static function () use ($hardCatalogue, $rbSpec, $hardWiring, $maxIntLimits, &$bCached, $vc2, $tc2): void {
                BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $hardWiring, $maxIntLimits, $bCached, $vc2, $tc2);
            }, 'resource-limit-exceeded');
        $check($hArea, "h2-overflow-cached-$startVal-call$callIdx-budget-stays-int", is_int($bCached) && $bCached === $startVal);
    }
}
$candBHighLimit = BitcoinPublicAddressAssembly::buildM07(BitcoinProviderWiring::defaultLabM07(), AssemblyLimits::fromValues(32, 64, 128, PHP_INT_MAX, 16));
$check($hArea, 'h2-candB-high-maxTotal-build-succeeds', count($candBHighLimit->supportedRoutes()) === 6);

// --- #3: Unconditional maxOccurrenceDepth guard including zero-step leaf flows ---
$zeroLeafPack = (static function (): ProtocolPack {
    $schema = bitcoinM07NetworkSchema();
    $net = ProtocolNetworkDefinition::fromSchema($schema, 'mainnet', ['p2pkhVersion' => '00', 'p2shVersion' => '05', 'segwitHrp' => 'bc']);
    $leafC = new ContractSpec('leaf-c', ['x' => 'bytes'], [], ['y' => 'bytes'], [], [], [], null, true);
    $rootC = new ContractSpec('root-c', ['x' => 'bytes'], [], ['out' => 'bytes'], [], [], [], null, true);
    return new ProtocolPack(
        'depthtest', 'r1', SecurityTier::PUBLIC_ONLY, $schema, [$net], [],
        ['leaf-c' => $leafC, 'root-c' => $rootC], [],
        [
            ['id' => 'leaf-f', 'contract' => 'leaf-c', 'steps' => [], 'outputs' => ['y' => ['input' => 'x']]],
            ['id' => 'mid-f', 'contract' => 'root-c', 'steps' => [['id' => 'l', 'composition' => 'leaf-f', 'inputs' => ['x' => ['input' => 'x']], 'parameters' => []]], 'outputs' => ['out' => ['step' => 'l', 'output' => 'y']]],
            ['id' => 'root-f', 'contract' => 'root-c', 'steps' => [['id' => 'm', 'composition' => 'mid-f', 'inputs' => ['x' => ['input' => 'x']], 'parameters' => []]], 'outputs' => ['out' => ['step' => 'm', 'output' => 'out']]],
        ],
        [new RouteSpec('mainnet', 'p2pkh', 'root-f', 'root-c')],
        ['sha256' => Packs\Sha256Provider::class],
    );
})();
$depthOnlyWiring = GenericProviderWiring::fromMap(['sha256' => new LabSha256Provider()], ['sha256' => Packs\Sha256Provider::class]);
$expectCore($hArea, 'h3-zero-step-leaf-at-depth3-rejected-by-maxDepth2', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolAssembly::fromPack($zeroLeafPack, $depthOnlyWiring, AssemblyLimits::fromValues(10, 10, 10, 10, 2)),
    'resource-limit-exceeded');
$depth3Asm = ProtocolAssembly::fromPack($zeroLeafPack, $depthOnlyWiring, AssemblyLimits::fromValues(10, 10, 10, 10, 3));
$check($hArea, 'h3-zero-step-leaf-at-depth3-accepted-by-maxDepth3',
    $depth3Asm->inspectRoute('mainnet/p2pkh')->stepCount === 0);
$expectCore($hArea, 'h3-candB-nested-composition-depth-enforced', CoreFailureReason::INVALID_DEFINITION,
    static fn () => BitcoinPublicAddressAssembly::buildM07(BitcoinProviderWiring::defaultLabM07(), AssemblyLimits::fromValues(32, 64, 128, 512, 1)),
    'resource-limit-exceeded');

// --- PR72-R1-NB2: Malformed flow step shapes & sibling parser fields (zero warnings, owned failures) ---
$stepMatrixPack = static function (callable $mutator): ProtocolPack {
    $base = buildBitcoinM07Pack();
    $flows = $mutator($base->flows);
    return new ProtocolPack(
        $base->protocolId, $base->revisionId, $base->maxSecurityTier, $base->networkSchema, $base->networks,
        $base->capabilities, $base->contracts, $base->projections, $flows, $base->routeSpecs, $base->requiredProviderContracts, $base->preludeLabel,
    );
};
$editHash160 = static function (callable $edit): callable {
    return static function (array $flows) use ($edit): array {
        foreach ($flows as &$f) {
            if ($f['id'] === 'hash160') {
                $f = $edit($f);
            }
        }
        unset($f);
        return $flows;
    };
};
$badStepCasesA = [
    'missing-inputs' => $editHash160(static function (array $fl): array { unset($fl['steps'][0]['inputs']); return $fl; }),
    'missing-parameters' => $editHash160(static function (array $fl): array { unset($fl['steps'][0]['parameters']); return $fl; }),
    'non-array-inputs' => $editHash160(static function (array $fl): array { $fl['steps'][0]['inputs'] = 'bad'; return $fl; }),
    'non-array-parameters' => $editHash160(static function (array $fl): array { $fl['steps'][0]['parameters'] = 123; return $fl; }),
    'step-not-array' => $editHash160(static function (array $fl): array { $fl['steps'][0] = 'bad-step'; return $fl; }),
    'assoc-steps' => $editHash160(static function (array $fl): array { $fl['steps'] = ['k' => $fl['steps'][0]]; return $fl; }),
    'missing-step-id' => $editHash160(static function (array $fl): array { unset($fl['steps'][0]['id']); return $fl; }),
    'bad-step-id-charset' => $editHash160(static function (array $fl): array { $fl['steps'][0]['id'] = 'bad id'; return $fl; }),
    'multiple-kind-keys' => $editHash160(static function (array $fl): array { $fl['steps'][0]['intent'] = 'hash160'; return $fl; }),
    'non-string-kind-value' => $editHash160(static function (array $fl): array { $fl['steps'][0]['capability'] = 99; return $fl; }),
    'non-array-flow-outputs' => $editHash160(static function (array $fl): array { $fl['outputs'] = 'bad'; return $fl; }),
    'extra-ref-key' => $editHash160(static function (array $fl): array { $fl['steps'][0]['inputs'] = ['bytes' => ['input' => 'bytes', 'extra' => 1]]; return $fl; }),
    'nested-field-projection' => $editHash160(static function (array $fl): array { $fl['steps'][0]['inputs'] = ['bytes' => ['from' => ['from' => ['input' => 'bytes'], 'field' => 'x'], 'field' => 'y']]; return $fl; }),
];
$zeroWarnings('step-shapes-candA', static function () use ($stepMatrixPack, $badStepCasesA, $expectCore, $hArea, $hardWiring): void {
    foreach ($badStepCasesA as $lbl => $mut) {
        $expectCore($hArea, "nb2-candA-malformed-step-$lbl", CoreFailureReason::INVALID_DEFINITION,
            static fn () => ProtocolAssembly::fromPack($stepMatrixPack($mut), $hardWiring));
    }
});

$parseFlowB = (new \ReflectionClass(BitcoinPublicAddressAssembly::class))->getMethod('parseBitcoinFlow');
$walkB = (new \ReflectionClass(BitcoinPublicAddressAssembly::class))->getMethod('enforceLimitsWalk');
$walkA = (new \ReflectionClass(BoundRoute::class))->getMethod('enforceLimitsWalk');
$bFlowBase = Packs\bitcoinM07Flows()[0];
$badBFlows = [
    'missing-inputs' => ['id' => 'sha', 'capability' => 'sha256', 'parameters' => []],
    'missing-parameters' => ['id' => 'sha', 'capability' => 'sha256', 'inputs' => ['bytes' => ['input' => 'bytes']]],
    'non-array-inputs' => ['id' => 'sha', 'capability' => 'sha256', 'inputs' => 'bad', 'parameters' => []],
    'non-array-parameters' => ['id' => 'sha', 'capability' => 'sha256', 'inputs' => ['bytes' => ['input' => 'bytes']], 'parameters' => 'bad'],
    'cap-int-with-intent' => ['id' => 'sha', 'capability' => 123, 'intent' => 'key-hash-address', 'inputs' => [], 'parameters' => []],
];
$zeroWarnings('step-shapes-candB-and-walks', static function () use ($parseFlowB, $walkB, $walkA, $bFlowBase, $badBFlows, $expectCore, $hArea): void {
    foreach ($badBFlows as $lbl => $step) {
        $fl = $bFlowBase;
        $fl['steps'][0] = $step;
        $expectCore($hArea, "nb2-candB-parseBitcoinFlow-$lbl", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $parseFlowB->invoke(null, $fl, ['hash160' => 1, 'bytes' => 1], 10));
    }
    $flAssoc = $bFlowBase;
    $flAssoc['steps'] = ['x' => $flAssoc['steps'][0]];
    $expectCore($hArea, 'nb2-candB-assoc-steps-rejected', CoreFailureReason::INVALID_DEFINITION,
        static fn () => $parseFlowB->invoke(null, $flAssoc, ['hash160' => 1], 10));

    foreach ([
        'missing-steps' => ['f' => ['id' => 'f']],
        'non-array-steps' => ['f' => ['id' => 'f', 'steps' => 'bad']],
        'bad-step-entry' => ['f' => ['id' => 'f', 'steps' => ['not-array']]],
        'missing-kind' => ['f' => ['id' => 'f', 'steps' => [['id' => 's']]]],
        'non-string-kind' => ['f' => ['id' => 'f', 'steps' => [['id' => 's', 'kind' => []]]]],
        'bad-noncap-kind' => ['f' => ['id' => 'f', 'steps' => [['id' => 's', 'kind' => 'weird']]]],
    ] as $wLbl => $wFlows) {
        $rn = 0;
        $tn = 0;
        $st = [];
        $expectCore($hArea, "nb2-candA-walk-defensive-$wLbl", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $walkA->invokeArgs(null, [$wFlows, 'f', [], 0, [], AssemblyLimits::defaultLimits(), &$rn, &$tn, &$st]));
        $rn2 = 0;
        $tn2 = 0;
        $st2 = [];
        $expectCore($hArea, "nb2-candB-walk-defensive-$wLbl", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $walkB->invokeArgs(null, [$wFlows, 'f', [], 0, [], AssemblyLimits::defaultLimits(), &$rn2, &$tn2, &$st2]));
    }
    $oneCapFlows = ['f' => ['id' => 'f', 'steps' => [['id' => 'a', 'kind' => 'capability'], ['id' => 'b', 'kind' => 'capability']]]];
    $maxCapLimits = AssemblyLimits::fromValues(10, 10, PHP_INT_MAX, PHP_INT_MAX, 10);
    foreach ([$walkA, $walkB] as $wIdx => $wm) {
        $rn = PHP_INT_MAX - 1;
        $tn = PHP_INT_MAX - 1;
        $st = [];
        $expectCore($hArea, "h2-walk-counter-overflow-safe-$wIdx", CoreFailureReason::INVALID_DEFINITION,
            static fn () => $wm->invokeArgs(null, [$oneCapFlows, 'f', [], 0, [], $maxCapLimits, &$rn, &$tn, &$st]));
    }
});

$expectCore($hArea, 'nb2-contractSpec-inputRequiredSubjects-array-value-owned', CoreFailureReason::INVALID_DEFINITION,
    static fn () => new ContractSpec('c1', ['p' => 'bytes'], [], ['o' => 'bytes'], [], [], ['p' => ['bad']]));
$expectCore($hArea, 'nb2-contractSpec-inputRequiredSubjects-unknown-port-owned', CoreFailureReason::INVALID_DEFINITION,
    static fn () => new ContractSpec('c1', ['p' => 'bytes'], [], ['o' => 'bytes'], [], [], ['other' => 'bytes']));

// --- #5b & PR72-NB4: SensitiveParameter trace redaction + fromSchema validator normalization ---
$secretParam = 'CANARY_ROOT_PARAMS_FITNESS_70_ABCDEF123456';
$refAsmRoutes = new \ReflectionProperty(ProtocolAssembly::class, 'routes');
$refAsmCaps = new \ReflectionProperty(ProtocolAssembly::class, 'capabilities');
$boundBtcRoute = $refAsmRoutes->getValue($candABtcAsm)['mainnet/p2pkh'];
$runtimeCapsBtc = $refAsmCaps->getValue($candABtcAsm);
$exRootParams = $expectCore($hArea, 's5b-directExecutor-rootParams-failure-owned', CoreFailureReason::INTERNAL_FAILURE,
    static fn () => DirectFrameExecutor::execute(
        $boundBtcRoute, $runtimeCapsBtc, ['request' => new \stdClass()], ['secret' => $secretParam], defaultBitcoinM07Wiring(), ['mainnet' => buildBitcoinM07Pack()->networks[0]],
    ));
$assertTraceCleanFor($exRootParams, [$secretParam], 's5b-directExecutor-rootParams-trace-and-raw-args-clean');

$exBytes32 = $expectCore($hArea, 's5b-bytes32-validator-bad-value-owned', CoreFailureReason::PROVIDER_FAILURE,
    static fn () => Packs\PackValidators::bytes32('digest', $secretParam));
$assertTraceCleanFor($exBytes32, [$secretParam], 's5b-bytes32-validator-trace-and-raw-args-clean');

$exHandlerIn = $expectCore($hArea, 's5b-p2pkhPayload-handler-bad-in-owned', CoreFailureReason::INTERNAL_FAILURE,
    static function () use ($secretParam): void {
        $net = ProtocolNetworkDefinition::fromSchema(bitcoinM07NetworkSchema(), 'mainnet', ['p2pkhVersion' => '00', 'p2shVersion' => '05', 'segwitHrp' => 'bc']);
        Packs\BitcoinPackOps::p2pkhPayload(['keyHash' => 'short', 'canary' => $secretParam], ['version' => "\x00"], defaultBitcoinM07Wiring(), new RouteRuntimeContext($net, 'p2pkh', ['mainnet' => $net]));
    });
$assertTraceCleanFor($exHandlerIn, [$secretParam], 's5b-p2pkhPayload-handler-trace-and-raw-args-clean');

$exFromSchema = $expectCore($hArea, 's5b-fromSchema-bad-param-owned', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolNetworkDefinition::fromSchema(bitcoinM07NetworkSchema(), 'mainnet', ['p2pkhVersion' => $secretParam, 'p2shVersion' => '05', 'segwitHrp' => 'bc']));
$assertTraceCleanFor($exFromSchema, [$secretParam], 's5b-fromSchema-parameters-trace-and-raw-args-clean');

$foreignSchema = new CandidateA\NetworkSchema(
    ['x' => static fn ($v) => throw new \RuntimeException('vendor-secret-' . $v)],
    ['p' => true],
    [],
);
$exForeignVal = $expectCore($hArea, 's5b-fromSchema-foreign-validator-throw-normalized', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolNetworkDefinition::fromSchema($foreignSchema, 'net1', ['x' => $secretParam]));
$assertTraceCleanFor($exForeignVal, [$secretParam], 's5b-fromSchema-normalized-validator-exception-trace-clean');

$metaForeignSchema = new CandidateA\NetworkSchema(
    ['x' => [Packs\PackValidators::class, 'hexByte']],
    ['p' => true],
    [],
    static fn ($pol, $m) => throw new \RuntimeException('meta-boom-' . $pol),
);
$exForeignMeta = $expectCore($hArea, 's5b-fromSchema-foreign-meta-validator-throw-normalized', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolNetworkDefinition::fromSchema($metaForeignSchema, 'net1', ['x' => '00'], ['p' => ['canary' => $secretParam]]));
$assertTraceCleanFor($exForeignMeta, [$secretParam], 's5b-fromSchema-normalized-meta-exception-trace-clean');

foreach ([
    'inputs' => ['inputs' => ['k' => $secretParam, 'bad' => new \stdClass()], 'params' => [], 'outputs' => []],
    'parameters' => ['inputs' => [], 'params' => ['k' => $secretParam, 'bad' => new \stdClass()], 'outputs' => []],
    'outputs' => ['inputs' => [], 'params' => [], 'outputs' => ['k' => $secretParam, 'bad' => new \stdClass()]],
] as $field => $parts) {
    $exDto = $expectCore($hArea, "pr72-nb4-stepView-$field-rejects-with-canary-owned", CoreFailureReason::INVALID_DEFINITION,
        static fn () => new StepInspectionView(['s'], 'cap', 'owned', 'PUBLIC_ONLY', false, [], [], $parts['inputs'], $parts['params'], $parts['outputs']));
    $assertTraceCleanFor($exDto, [$secretParam], "pr72-nb4-stepView-$field-trace-json-and-raw-args-clean");
}
$exRouteOut = $expectCore($hArea, 'pr72-nb4-routeView-outputs-canary-owned', CoreFailureReason::INVALID_DEFINITION,
    static fn () => new RouteInspectionView('k', 'n', 'p', 'b', 'r', 0, [], ['k' => $secretParam, 'bad' => new \stdClass()]));
$assertTraceCleanFor($exRouteOut, [$secretParam], 'pr72-nb4-routeView-outputs-trace-clean');

$hasSensitiveAttr = static function (\ReflectionFunctionAbstract $fn, string $paramName): bool {
    foreach ($fn->getParameters() as $param) {
        if ($param->getName() === $paramName) {
            return $param->getAttributes(\SensitiveParameter::class) !== [];
        }
    }
    return false;
};
$sensitiveAttrTargets = [
    [new \ReflectionFunction('PayCryptoMe\\FitnessLab\\CandidateA\\detachDataDeep'), 'value'],
    [new \ReflectionMethod(DirectFrameExecutor::class, 'execute'), 'rootInputs'],
    [new \ReflectionMethod(DirectFrameExecutor::class, 'execute'), 'rootParams'],
    [new \ReflectionMethod(DirectFrameExecutor::class, 'readOrigin'), 'rootParams'],
    [new \ReflectionMethod(DirectFrameExecutor::class, 'readOrigin'), 'frame'],
    [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'inputs'],
    [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'parameters'],
    [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'outputs'],
    [new \ReflectionMethod(RouteInspectionView::class, '__construct'), 'outputs'],
    [new \ReflectionMethod(RouteRuntimeContext::class, '__construct'), 'meta'],
    [new \ReflectionMethod(ProtocolNetworkDefinition::class, 'fromSchema'), 'parameters'],
    [new \ReflectionMethod(ProtocolNetworkDefinition::class, 'fromSchema'), 'policyMetadata'],
    [new \ReflectionMethod(BitcoinAdmittedRequest::class, '__construct'), 'relativePath'],
    [new \ReflectionMethod(BitcoinPublicAddressResult::class, '__construct'), 'address'],
    [new \ReflectionMethod(BitcoinPublicAddressResult::class, '__construct'), 'relativePath'],
    [new \ReflectionMethod(Packs\PackValidators::class, 'bytes32'), 'val'],
    [new \ReflectionMethod(Packs\PackValidators::class, 'bytes20'), 'val'],
    [new \ReflectionMethod(Packs\BitcoinPackOps::class, 'p2pkhPayload'), 'in'],
    [new \ReflectionMethod(Packs\BitcoinPackOps::class, 'p2pkhPayload'), 'params'],
    [new \ReflectionMethod(Packs\BitcoinPackOps::class, 'p2pkhPayload'), 'wiring'],
    [new \ReflectionMethod(Packs\BitcoinPackOps::class, 'resultAdapter'), 'exports'],
    [new \ReflectionMethod(Packs\MoneroPackOps::class, 'integratedPayload'), 'in'],
    [new \ReflectionMethod(Packs\MoneroPackOps::class, 'integratedPayload'), 'params'],
    [new \ReflectionMethod(Packs\MoneroPackOps::class, 'integratedPayload'), 'wiring'],
    [new \ReflectionMethod(Packs\MoneroPackOps::class, 'resultAdapter'), 'exports'],
    [new \ReflectionMethod(Packs\MoneroPackOps::class, 'verifyPolicyAndNetExport'), 'exports'],
];
$allAttrMarked = true;
foreach ($sensitiveAttrTargets as [$rfn, $pname]) {
    if (!$hasSensitiveAttr($rfn, $pname)) {
        $allAttrMarked = false;
        break;
    }
}
$check($hArea, 's5b-reflection-all-sensitive-parameter-targets-marked', $allAttrMarked);

// --- #7: Deep detachment of & aliases, rejection of objects/closures/resources, type-checked view children ---
$openRes7 = fopen('php://memory', 'r');
$closedRes7 = fopen('php://memory', 'r');
if (is_resource($closedRes7)) {
    fclose($closedRes7);
}
$zeroWarnings('dto-detach-object-rejections', static function () use ($openRes7, $closedRes7, $expectCore, $hArea, $boundBtcRoute): void {
    foreach (['stdClass' => new \stdClass(), 'closure' => static fn () => 1, 'open-resource' => $openRes7, 'closed-resource' => $closedRes7] as $badKind => $badVal) {
        $expectCore($hArea, "h7-detachDataDeep-rejects-$badKind", CoreFailureReason::INVALID_DEFINITION,
            static fn () => CandidateA\detachDataDeep(['outer' => ['inner' => $badVal]]));

        foreach (['inputs' => [$badVal], 'params' => [$badVal], 'outputs' => [$badVal]] as $slot => $valArr) {
            $i = $slot === 'inputs' ? $valArr : [];
            $p = $slot === 'params' ? $valArr : [];
            $o = $slot === 'outputs' ? $valArr : [];
            $expectCore($hArea, "h7-stepView-$slot-rejects-$badKind", CoreFailureReason::INVALID_DEFINITION,
                static fn () => new StepInspectionView(['s'], 'cap', 'owned', 'PUBLIC_ONLY', false, [], [], $i, $p, $o));
        }
        $expectCore($hArea, "h7-routeView-outputs-rejects-$badKind", CoreFailureReason::INVALID_DEFINITION,
            static fn () => new RouteInspectionView('k', 'n', 'p', 'b', 'r', 0, [], ['x' => $badVal]));
        $expectCore($hArea, "h7-lineageFact-tags-rejects-$badKind", CoreFailureReason::INVALID_DEFINITION,
            static fn () => new LineageFact('t', 'o', [], [], SecurityTier::PUBLIC_ONLY, null, null, ['t' => $badVal]));
        $expectCore($hArea, "h7-candB-stepView-at-rejects-$badKind", CoreFailureReason::INVALID_DEFINITION,
            static fn () => new BitcoinStepInspectionView([$badVal], 'cap', 'owned', []));
    }
    // Non-view elements in view child collections rejected cleanly.
    $expectCore($hArea, 'h7-candA-routeView-non-step-element-rejected', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new RouteInspectionView('k', 'n', 'p', 'b', 'r', 1, [new \stdClass()], []));
    $expectCore($hArea, 'h7-candA-asmView-non-route-element-rejected', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new AssemblyInspectionView('p', 'r', 'PUBLIC_ONLY', 'd', null, [], [], ['k' => new \stdClass()]));
    $expectCore($hArea, 'h7-candB-routeView-non-step-element-rejected', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new BitcoinRouteInspectionView('k', 'n', 'p', 1, [new \stdClass()]));
    $expectCore($hArea, 'h7-candB-asmView-non-route-element-rejected', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new BitcoinAssemblyInspectionView('r', 'd', [], [], ['k' => 'not-a-route-view']));

    // RouteRuntimeContext meta rejects mutable object handles so caller cannot mutate ctx->meta->pub later.
    $net = $boundBtcRoute->network;
    $expectCore($hArea, 'h7-routeContext-meta-rejects-stdClass-object-handle', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new RouteRuntimeContext($net, 'p2pkh', [$net->identifier => $net], ['metaObj' => new \stdClass()]));
});

if (is_resource($openRes7)) {
    fclose($openRes7);
}

// & reference-alias detachment proofs on all retained data arrays.
$aliasScalar = 'orig-value';
$stepViewAlias = new StepInspectionView(
    [&$aliasScalar], 'cap', 'owned', 'PUBLIC_ONLY', false, [&$aliasScalar], [],
    ['a' => ['b' => &$aliasScalar]], ['p' => &$aliasScalar], ['o' => &$aliasScalar],
);
$routeOutAlias = new RouteInspectionView('k', 'n', 'p', 'b', 'r', 0, [], ['x' => [&$aliasScalar]]);
$asmRoutesAlias = new AssemblyInspectionView('p', 'r', 'PUBLIC_ONLY', 'd', null, [&$aliasScalar], ['c' => &$aliasScalar], []);
$factAlias = new LineageFact('t', 'o', [&$aliasScalar], [&$aliasScalar], SecurityTier::PUBLIC_ONLY, null, null, ['k' => [&$aliasScalar]]);
$bStepAlias = new BitcoinStepInspectionView([&$aliasScalar], 'cap', 'owned', [&$aliasScalar]);
$pathCoord = 7;
$btcReqAlias = new BitcoinAdmittedRequest('mainnet', 'p2pkh', 'xpub-key', [&$pathCoord]);
$btcResAlias = new BitcoinPublicAddressResult('addr', 'mainnet', 'p2pkh', [&$pathCoord]);
$aliasScalar = 'TAMPERED';
$pathCoord = 99;
$check($hArea, 'h7-stepView-all-arrays-strip-amp-references',
    $stepViewAlias->at === ['orig-value'] && $stepViewAlias->providerContracts === ['orig-value']
    && $stepViewAlias->inputs['a']['b'] === 'orig-value' && $stepViewAlias->parameters['p'] === 'orig-value'
    && $stepViewAlias->outputs['o'] === 'orig-value'
);
$check($hArea, 'h7-routeView-and-asmView-outputs-strip-amp-references',
    $routeOutAlias->outputs['x'][0] === 'orig-value' && $asmRoutesAlias->supportedRoutes[0] === 'orig-value' && $asmRoutesAlias->providerBindings['c'] === 'orig-value');
$check($hArea, 'h7-lineageFact-and-candBStepView-strip-amp-references',
    $factAlias->sourceOrigins[0] === 'orig-value' && $factAlias->networkOrigins[0] === 'orig-value' && $factAlias->tags['k'][0] === 'orig-value'
    && $bStepAlias->at[0] === 'orig-value' && $bStepAlias->providerContracts[0] === 'orig-value');
$check($hArea, 'h7-admittedRequest-and-result-relativePath-strip-amp-references',
    $btcReqAlias->relativePath === [7] && $btcResAlias->relativePath === [7]);

// Public inspect() produces fresh detached view instances on each call.
$viewFresh1 = $candABtcAsm->inspect();
$viewFresh2 = $candABtcAsm->inspect();
$check($hArea, 'h7-candA-inspect-fresh-equal-but-distinct-dtos', $viewFresh1 !== $viewFresh2 && $viewFresh1 == $viewFresh2);
$viewB1 = $candBBtcAsm->inspect();
$viewB2 = $candBBtcAsm->inspect();
$check($hArea, 'h7-candB-inspect-fresh-equal-but-distinct-dtos', $viewB1 !== $viewB2 && $viewB1 == $viewB2);

// --- Weak-caller (declare(strict_types=0) via weak-caller-fitness.php, zero eval()) hardening matrix ---
$weakCanary = 'WEAK_CALLER_SECRET_CANARY_99_ABCDEF12345';
$hardBtcNet = $hardCatalogue->networksById['mainnet'];
$weakErrors = [];
$negWb = -12;
$rbWb = 5;
$maxWb = PHP_INT_MAX;

$zeroWarnings('weak-callers-hardening-executed', static function () use ($weak, $hardBtcNet, $hardCatalogue, $hardWiring, $rbSpec, $rbWalkLimits, $maxIntLimits, $expectCore, $hArea, &$weakErrors, &$negWb, &$rbWb, &$maxWb): void {
    $weakErrors['spec-extra-key'] = $expectCore($hArea, 'weak-routeSpec-extra-key-rejected-at-bound', CoreFailureReason::INVALID_DEFINITION,
        static function () use ($weak, $hardCatalogue, $hardWiring): void {
            $spec = ($weak['candidateARouteSpec'])('mainnet', 'p2pkh', 'public-address', 'public-address', [['at' => ['encode'], 'composition' => 'p2pkh-address', 'extra' => 1]]);
            $b = 0;
            ($weak['candidateABoundRouteBudget'])($hardCatalogue, $spec, $hardWiring, $b);
        });
    $weakErrors['neg-budget'] = $expectCore($hArea, 'weak-boundRoute-negative-budget-owned', CoreFailureReason::MALFORMED_INPUT,
        static function () use ($weak, $hardCatalogue, $rbSpec, $hardWiring, &$negWb): void {
            ($weak['candidateABoundRouteBudget'])($hardCatalogue, $rbSpec, $hardWiring, $negWb);
        });
    $weakErrors['rb-budget'] = $expectCore($hArea, 'weak-boundRoute-walk-rollback-owned', CoreFailureReason::INVALID_DEFINITION,
        static function () use ($weak, $hardCatalogue, $rbSpec, $hardWiring, $rbWalkLimits, &$rbWb): void {
            ($weak['candidateABoundRouteBudget'])($hardCatalogue, $rbSpec, $hardWiring, $rbWb, $rbWalkLimits);
        });
    $weakErrors['max-budget-1'] = $expectCore($hArea, 'weak-boundRoute-maxint-budget-call1-owned', CoreFailureReason::INVALID_DEFINITION,
        static function () use ($weak, $hardCatalogue, $rbSpec, $hardWiring, $maxIntLimits, &$maxWb): void {
            ($weak['candidateABoundRouteBudget'])($hardCatalogue, $rbSpec, $hardWiring, $maxWb, $maxIntLimits);
        });
    $weakErrors['max-budget-2'] = $expectCore($hArea, 'weak-boundRoute-maxint-budget-call2-owned', CoreFailureReason::INVALID_DEFINITION,
        static function () use ($weak, $hardCatalogue, $rbSpec, $hardWiring, $maxIntLimits, &$maxWb): void {
            ($weak['candidateABoundRouteBudget'])($hardCatalogue, $rbSpec, $hardWiring, $maxWb, $maxIntLimits);
        });
    $weakErrors['step-view'] = $expectCore($hArea, 'weak-stepView-stdClass-owned', CoreFailureReason::INVALID_DEFINITION,
        static fn () => ($weak['candidateAStepView'])(['s'], ['x' => new \stdClass()], [], []));
    $weakErrors['route-view'] = $expectCore($hArea, 'weak-routeView-non-array-output-object-owned', CoreFailureReason::INVALID_DEFINITION,
        static fn () => ($weak['candidateARouteView'])(['o' => new \stdClass()]));
    $weakErrors['asm-view'] = $expectCore($hArea, 'weak-asmView-stdClass-owned', CoreFailureReason::INVALID_DEFINITION,
        static fn () => ($weak['candidateAAssemblyView'])([new \stdClass()]));
    $weakErrors['b-step-view'] = $expectCore($hArea, 'weak-candB-stepView-stdClass-owned', CoreFailureReason::INVALID_DEFINITION,
        static fn () => ($weak['candidateBStepView'])([new \stdClass()]));
    $weakErrors['b-route-view'] = $expectCore($hArea, 'weak-candB-routeView-nonView-owned', CoreFailureReason::INVALID_DEFINITION,
        static fn () => ($weak['candidateBRouteView'])(['not-a-step-view']));
    $weakErrors['b-asm-view'] = $expectCore($hArea, 'weak-candB-asmView-stdClass-owned', CoreFailureReason::INVALID_DEFINITION,
        static fn () => ($weak['candidateBAssemblyView'])(['r' => new \stdClass()]));
    $weakErrors['route-ctx'] = $expectCore($hArea, 'weak-routeContext-meta-stdClass-owned', CoreFailureReason::INVALID_DEFINITION,
        static fn () => ($weak['candidateARouteContextMeta'])($hardBtcNet, ['o' => new \stdClass()]));
    $weakErrors['bytes32-array'] = $expectCore($hArea, 'weak-bytes32-array-val-owned-no-TypeError', CoreFailureReason::PROVIDER_FAILURE,
        static fn () => ($weak['packBytes32Validator'])(['secret' => 'x']));
    $weakErrors['p2pkh-payload'] = $expectCore($hArea, 'weak-p2pkhPayload-handler-bad-in-owned', CoreFailureReason::INTERNAL_FAILURE,
        static fn () => ($weak['packP2pkhPayloadOp'])($hardBtcNet, ['keyHash' => 'short']));

    // Canary-bearing rejection cases captured separately below.
});

// Canary redaction checks executed at top-level scope AFTER throws so test helper params never enter traces.
$canaryErrorCases = [
    'weak-detach-canary' => [CoreFailureReason::INVALID_DEFINITION, static fn () => ($weak['candidateADetachDataDeep'])(['c' => $weakCanary, 'x' => new \stdClass()])],
    'weak-stepView-canary' => [CoreFailureReason::INVALID_DEFINITION, static fn () => ($weak['candidateAStepView'])(['s'], ['c' => $weakCanary, 'o' => new \stdClass()], [], [])],
    'weak-routeCtx-canary' => [CoreFailureReason::INVALID_DEFINITION, static fn () => ($weak['candidateARouteContextMeta'])($hardBtcNet, ['c' => $weakCanary, 'o' => new \stdClass()])],
    'weak-bytes32-canary-arr' => [CoreFailureReason::PROVIDER_FAILURE, static fn () => ($weak['packBytes32Validator'])(['secret' => $weakCanary])],
    'weak-bytes32-canary-str' => [CoreFailureReason::PROVIDER_FAILURE, static fn () => ($weak['packBytes32Validator'])($weakCanary)],
    'weak-p2pkh-canary' => [CoreFailureReason::INTERNAL_FAILURE, static fn () => ($weak['packP2pkhPayloadOp'])($hardBtcNet, ['keyHash' => 'short', 'c' => $weakCanary])],
    'weak-fromSchema-canary' => [CoreFailureReason::INVALID_DEFINITION, static fn () => ($weak['candidateANetworkFromSchema'])(bitcoinM07NetworkSchema(), 'mainnet', ['p2pkhVersion' => $weakCanary, 'p2shVersion' => '05', 'segwitHrp' => 'bc'])],
];
foreach ($canaryErrorCases as $cLbl => [$cReason, $cFn]) {
    $e = $expectCore($hArea, "weak-canary-case-owned-$cLbl", $cReason, $cFn);
    $assertTraceCleanFor($e, [$weakCanary], "$cLbl-trace-json-str-args-clean");
}
foreach ($weakErrors as $wLbl => $wEx) {
    $assertTraceCleanFor($wEx, [$weakCanary], "weak-noncanary-case-still-clean-$wLbl");
}
$check($hArea, 'weak-budgets-unchanged-after-rejections', $negWb === -12 && $rbWb === 5 && is_int($maxWb) && $maxWb === PHP_INT_MAX);

// Weak-caller & reference-alias detachment proofs through mixed/array wrappers.
$wCoord = 5;
$wReq = ($weak['btcAdmittedRequestNew'])('xpub-key', [&$wCoord]);
$wRes = ($weak['btcResultNew'])('addr-text', [&$wCoord]);
$wSeg = 'seg-a';
$wStepView = ($weak['candidateAStepView'])([&$wSeg], [], [], []);
$wBStepView = ($weak['candidateBStepView'])([&$wSeg]);
$wCoord = 99;
$wSeg = 'tampered';
$check($hArea, 'weak-dto-and-path-arrays-detached-from-refs',
    $wReq->relativePath === [5] && $wRes->relativePath === [5] && $wStepView->at === ['seg-a'] && $wBStepView->at === ['seg-a']);

// --- Issue #69 Double-Check Additive Hardening (F-1 through F-6) ---

// F-1: Close CP-09 SecurityTier bypass on parameters channel & capability securityTier ceiling.
$f1Schema = new CandidateA\NetworkSchema(['tag' => [Packs\PackValidators::class, 'hrpString']], ['p' => true], ['tag' => 'pub-tag']);
$f1Net = ProtocolNetworkDefinition::fromSchema($f1Schema, 'net', ['tag' => 'ok']);
$f1Wiring = GenericProviderWiring::fromMap(['sha256' => new LabSha256Provider()], ['sha256' => Packs\Sha256Provider::class]);
$f1NoopHandler = static fn (array $in, array $params, GenericProviderWiring $w, RouteRuntimeContext $ctx): array => ['out' => 'public'];
$f1OutVal = static fn (string $port, mixed $val): string => is_string($val) ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
$f1Contract = new ContractSpec(
    id: 'f1-contract',
    inputs: ['secretIn' => 'secret-blob'],
    parameters: ['network' => 'network-context'],
    outputs: ['out' => 'pub-out'],
    inputTiers: ['secretIn' => SecurityTier::VIEW_ONLY],
    outputTiers: ['out' => SecurityTier::PUBLIC_ONLY],
);

// F-1a: VIEW_ONLY root input wired into PUBLIC_ONLY capability's parameters slot (even with clearsSensitivity: true) -> sensitivity-leak!
$f1ParamLeakPack = new ProtocolPack(
    protocolId: 'f1test',
    revisionId: 'r1',
    maxSecurityTier: SecurityTier::VIEW_ONLY,
    networkSchema: $f1Schema,
    networks: [$f1Net],
    capabilities: [
        new CandidateA\CapabilityDescriptor(
            id: 'pub-cap-param',
            ownership: 'owned',
            providerContracts: [],
            inputs: [],
            parameters: ['leaked' => ['secret-blob']],
            outputs: ['out' => 'pub-out'],
            handler: $f1NoopHandler,
            outputValidator: $f1OutVal,
            securityTier: SecurityTier::PUBLIC_ONLY,
            clearsSensitivity: true,
        ),
    ],
    contracts: [$f1Contract],
    projections: [],
    flows: [[
        'id' => 'f1-flow',
        'contract' => 'f1-contract',
        'steps' => [[
            'id' => 's1',
            'capability' => 'pub-cap-param',
            'inputs' => [],
            'parameters' => ['leaked' => ['input' => 'secretIn']],
        ]],
        'outputs' => ['out' => ['step' => 's1', 'output' => 'out']],
    ]],
    routeSpecs: [new RouteSpec('net', 'p', 'f1-flow', 'f1-contract')],
    requiredProviderContracts: ['sha256' => Packs\Sha256Provider::class],
);
$expectCore($hArea, 'f1-view-only-into-public-cap-parameters-clearsSensitivity-rejected', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolAssembly::fromPack($f1ParamLeakPack, $f1Wiring), 'sensitivity-leak');

// F-1b: VIEW_ONLY root input wired into VIEW_ONLY capability's parameters slot -> still rejected (parameters are PUBLIC_ONLY)!
$f1ViewCapParamPack = new ProtocolPack(
    protocolId: 'f1test',
    revisionId: 'r2',
    maxSecurityTier: SecurityTier::VIEW_ONLY,
    networkSchema: $f1Schema,
    networks: [$f1Net],
    capabilities: [
        new CandidateA\CapabilityDescriptor(
            id: 'view-cap-param',
            ownership: 'owned',
            providerContracts: [],
            inputs: [],
            parameters: ['leaked' => ['secret-blob']],
            outputs: ['out' => 'pub-out'],
            handler: $f1NoopHandler,
            outputValidator: $f1OutVal,
            securityTier: SecurityTier::VIEW_ONLY,
            clearsSensitivity: true,
        ),
    ],
    contracts: [$f1Contract],
    projections: [],
    flows: [[
        'id' => 'f1-flow',
        'contract' => 'f1-contract',
        'steps' => [[
            'id' => 's1',
            'capability' => 'view-cap-param',
            'inputs' => [],
            'parameters' => ['leaked' => ['input' => 'secretIn']],
        ]],
        'outputs' => ['out' => ['step' => 's1', 'output' => 'out']],
    ]],
    routeSpecs: [new RouteSpec('net', 'p', 'f1-flow', 'f1-contract')],
    requiredProviderContracts: ['sha256' => Packs\Sha256Provider::class],
);
$expectCore($hArea, 'f1-view-only-into-view-cap-parameters-rejected', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolAssembly::fromPack($f1ViewCapParamPack, $f1Wiring), 'sensitivity-leak');

// F-1c: PUBLIC_ONLY capability with misdeclared VIEW_ONLY inputTier cannot accept VIEW_ONLY input!
$f1PubCapTierBypassPack = new ProtocolPack(
    protocolId: 'f1test',
    revisionId: 'r3',
    maxSecurityTier: SecurityTier::VIEW_ONLY,
    networkSchema: $f1Schema,
    networks: [$f1Net],
    capabilities: [
        new CandidateA\CapabilityDescriptor(
            id: 'pub-cap-bad-tier',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['x' => ['secret-blob']],
            parameters: [],
            outputs: ['out' => 'pub-out'],
            handler: $f1NoopHandler,
            outputValidator: $f1OutVal,
            securityTier: SecurityTier::PUBLIC_ONLY,
            inputTiers: ['x' => SecurityTier::VIEW_ONLY],
            clearsSensitivity: true,
        ),
    ],
    contracts: [$f1Contract],
    projections: [],
    flows: [[
        'id' => 'f1-flow',
        'contract' => 'f1-contract',
        'steps' => [[
            'id' => 's1',
            'capability' => 'pub-cap-bad-tier',
            'inputs' => ['x' => ['input' => 'secretIn']],
            'parameters' => [],
        ]],
        'outputs' => ['out' => ['step' => 's1', 'output' => 'out']],
    ]],
    routeSpecs: [new RouteSpec('net', 'p', 'f1-flow', 'f1-contract')],
    requiredProviderContracts: ['sha256' => Packs\Sha256Provider::class],
);
$expectCore($hArea, 'f1-public-cap-cannot-accept-view-only-input-even-if-inputTier-declared', CoreFailureReason::INVALID_DEFINITION,
    static fn () => ProtocolAssembly::fromPack($f1PubCapTierBypassPack, $f1Wiring), 'sensitivity-leak');

// F-1d: Positive control — PUBLIC_ONLY parameter bound into PUBLIC_ONLY capability's parameters slot succeeds!
$f1PubControlPack = new ProtocolPack(
    protocolId: 'f1test',
    revisionId: 'r4',
    maxSecurityTier: SecurityTier::PUBLIC_ONLY,
    networkSchema: $f1Schema,
    networks: [$f1Net],
    capabilities: [
        new CandidateA\CapabilityDescriptor(
            id: 'pub-cap-ok',
            ownership: 'owned',
            providerContracts: [],
            inputs: [],
            parameters: ['tag' => ['pub-tag']],
            outputs: ['out' => 'pub-out'],
            handler: $f1NoopHandler,
            outputValidator: $f1OutVal,
            securityTier: SecurityTier::PUBLIC_ONLY,
        ),
    ],
    contracts: [new ContractSpec('f1-pub-c', [], ['network' => 'network-context'], ['out' => 'pub-out'])],
    projections: [],
    flows: [[
        'id' => 'f1-flow',
        'contract' => 'f1-pub-c',
        'steps' => [[
            'id' => 's1',
            'capability' => 'pub-cap-ok',
            'inputs' => [],
            'parameters' => ['tag' => ['from' => ['parameter' => 'network'], 'field' => 'tag']],
        ]],
        'outputs' => ['out' => ['step' => 's1', 'output' => 'out']],
    ]],
    routeSpecs: [new RouteSpec('net', 'p', 'f1-flow', 'f1-pub-c')],
    requiredProviderContracts: ['sha256' => Packs\Sha256Provider::class],
);
$f1OkAsm = ProtocolAssembly::fromPack($f1PubControlPack, $f1Wiring);
$check($hArea, 'f1-public-parameter-into-public-cap-control-succeeds', $f1OkAsm->execute('net', 'p', []) === ['out' => 'public']);

// F-2: Exact-order structural catalogueDigest in BOTH Candidate A and Candidate B.
$f2MakePack = static function (array $flows) use ($f1Schema, $f1Net, $f1NoopHandler, $f1OutVal): ProtocolPack {
    $cap = new CandidateA\CapabilityDescriptor('cap-a', 'owned', [], ['a' => ['bytes']], ['p' => ['pub-tag']], ['o' => 'bytes'], $f1NoopHandler, $f1OutVal);
    $capB = new CandidateA\CapabilityDescriptor('cap-b', 'owned', [], ['a' => ['bytes']], ['p' => ['pub-tag']], ['o' => 'bytes'], $f1NoopHandler, $f1OutVal);
    $c = new ContractSpec('c', ['x' => 'bytes', 'y' => 'bytes'], ['p1' => 'pub-tag', 'p2' => 'pub-tag'], ['out' => 'bytes']);
    return new ProtocolPack(
        'f2proto', 'r1', SecurityTier::PUBLIC_ONLY, $f1Schema, [$f1Net],
        [$cap, $capB], [$c], [], $flows,
        [new RouteSpec('net', 'p', 'main', 'c')],
        ['sha256' => Packs\Sha256Provider::class],
    );
};
$f2BaseFlow = [
    'id' => 'main',
    'contract' => 'c',
    'steps' => [
        ['id' => 's1', 'capability' => 'cap-a', 'inputs' => ['a' => ['input' => 'x']], 'parameters' => ['p' => ['parameter' => 'p1']]],
        ['id' => 's2', 'capability' => 'cap-b', 'inputs' => ['a' => ['input' => 'y']], 'parameters' => ['p' => ['parameter' => 'p2']]],
    ],
    'outputs' => ['out' => ['step' => 's2', 'output' => 'o']],
];
$f2AuxFlow = [
    'id' => 'aux',
    'contract' => 'c',
    'steps' => [
        ['id' => 's1', 'capability' => 'cap-a', 'inputs' => ['a' => ['input' => 'x']], 'parameters' => ['p' => ['parameter' => 'p1']]],
    ],
    'outputs' => ['out' => ['step' => 's1', 'output' => 'o']],
];
$f2DigestBase = VerifiedFlowCatalogue::fromPack($f2MakePack([$f2BaseFlow, $f2AuxFlow]))->catalogueDigest;
$f2DigestSame = VerifiedFlowCatalogue::fromPack($f2MakePack([$f2BaseFlow, $f2AuxFlow]))->catalogueDigest;
$check($hArea, 'f2-candA-identical-catalogue-same-digest', $f2DigestBase === $f2DigestSame);

$f2RenameStep = $f2BaseFlow;
$f2RenameStep['steps'][0]['id'] = 's1-renamed';
$f2SwapSteps = $f2BaseFlow;
$f2SwapSteps['steps'] = [$f2BaseFlow['steps'][1], $f2BaseFlow['steps'][0]];
$f2ChangeTarget = $f2BaseFlow;
$f2ChangeTarget['steps'][0]['capability'] = 'cap-b';
$f2ChangeInput = $f2BaseFlow;
$f2ChangeInput['steps'][0]['inputs']['a'] = ['input' => 'y'];
$f2ChangeParam = $f2BaseFlow;
$f2ChangeParam['steps'][0]['parameters']['p'] = ['parameter' => 'p2'];
$f2ChangeOutput = $f2BaseFlow;
$f2ChangeOutput['outputs']['out'] = ['step' => 's1', 'output' => 'o'];

$f2Variants = [
    'rename-step' => [$f2RenameStep, $f2AuxFlow],
    'swap-step-order' => [$f2SwapSteps, $f2AuxFlow],
    'change-target' => [$f2ChangeTarget, $f2AuxFlow],
    'change-input-binding' => [$f2ChangeInput, $f2AuxFlow],
    'change-param-binding' => [$f2ChangeParam, $f2AuxFlow],
    'change-output-binding' => [$f2ChangeOutput, $f2AuxFlow],
    'swap-flow-order' => [$f2AuxFlow, $f2BaseFlow],
];
$f2SeenDigests = [$f2DigestBase => 'base'];
foreach ($f2Variants as $vName => $vFlows) {
    $d = VerifiedFlowCatalogue::fromPack($f2MakePack($vFlows))->catalogueDigest;
    $check($hArea, "f2-candA-digest-changes-on-$vName", $d !== $f2DigestBase && !isset($f2SeenDigests[$d]));
    $f2SeenDigests[$d] = $vName;
}

// Candidate B structural digest verification via Reflection on parseBitcoinFlow + hashParsedFlow.
$hashFlowB = (new \ReflectionClass(BitcoinPublicAddressAssembly::class))->getMethod('hashParsedFlow');
$candBDigestOf = static function (array $rawFlows) use ($parseFlowB, $hashFlowB): string {
    $ctx = hash_init('sha256');
    hash_update($ctx, "candB-test\0");
    foreach ($rawFlows as $rf) {
        $parsed = $parseFlowB->invoke(null, $rf, ['c' => 1], 16);
        $hashFlowB->invoke(null, $ctx, $parsed);
    }
    return hash_final($ctx);
};
$f2BDigestBase = $candBDigestOf([$f2BaseFlow, $f2AuxFlow]);
$f2BSeen = [$f2BDigestBase => 'base'];
foreach ($f2Variants as $vName => $vFlows) {
    $bd = $candBDigestOf($vFlows);
    $check($hArea, "f2-candB-digest-changes-on-$vName", $bd !== $f2BDigestBase && !isset($f2BSeen[$bd]));
    $f2BSeen[$bd] = $vName;
}

// F-3: Transitive #[\SensitiveParameter], weak-caller F3 parity on Bitcoin DTOs, & view structural validation.
$f3SensitiveTargets = [
    [new \ReflectionMethod(LineageFact::class, '__construct'), 'sourceOrigins'],
    [new \ReflectionMethod(LineageFact::class, '__construct'), 'networkOrigins'],
    [new \ReflectionMethod(LineageFact::class, '__construct'), 'tags'],
    [new \ReflectionMethod(RouteSpec::class, '__construct'), 'targets'],
    [new \ReflectionMethod(ProtocolPack::class, '__construct'), 'flows'],
    [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'at'],
    [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'providerContracts'],
    [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'providerLabels'],
    [new \ReflectionMethod(BitcoinStepInspectionView::class, '__construct'), 'at'],
    [new \ReflectionMethod(BitcoinStepInspectionView::class, '__construct'), 'providerContracts'],
    [new \ReflectionMethod(Packs\BitcoinExtendedPublicNode::class, '__construct'), 'version'],
    [new \ReflectionMethod(Packs\BitcoinExtendedPublicNode::class, '__construct'), 'depth'],
    [new \ReflectionMethod(Packs\BitcoinExtendedPublicNode::class, '__construct'), 'parentFingerprint'],
    [new \ReflectionMethod(Packs\BitcoinExtendedPublicNode::class, '__construct'), 'childNumber'],
    [new \ReflectionMethod(Packs\BitcoinExtendedPublicNode::class, '__construct'), 'chainCode'],
    [new \ReflectionMethod(Packs\BitcoinExtendedPublicNode::class, '__construct'), 'publicKey'],
    [new \ReflectionMethod(MoneroAddressResult::class, '__construct'), 'address'],
    [new \ReflectionMethod(MoneroAddressResult::class, '__construct'), 'major'],
    [new \ReflectionMethod(MoneroAddressResult::class, '__construct'), 'minor'],
    [new \ReflectionMethod(MoneroAddressResult::class, '__construct'), 'paymentIdHex'],
    [new \ReflectionMethod(BitcoinAdmittedRequest::class, '__construct'), 'networkId'],
    [new \ReflectionMethod(BitcoinAdmittedRequest::class, '__construct'), 'policy'],
    [new \ReflectionMethod(BitcoinAdmittedRequest::class, '__construct'), 'extendedPublicKey'],
    [new \ReflectionMethod(BitcoinAdmittedRequest::class, '__construct'), 'relativePath'],
    [new \ReflectionMethod(BitcoinPublicAddressResult::class, '__construct'), 'address'],
    [new \ReflectionMethod(BitcoinPublicAddressResult::class, '__construct'), 'relativePath'],
    [new \ReflectionFunction($weak['candidateBDerivePublic']), 'extendedPublicKey'],
    [new \ReflectionFunction($weak['candidateBDerivePublic']), 'relativePath'],
    [new \ReflectionFunction($weak['candidateARouteSpec']), 'targets'],
    [new \ReflectionFunction($weak['candidateAStepView']), 'at'],
    [new \ReflectionFunction($weak['candidateAAssemblyView']), 'supportedRoutes'],
    [new \ReflectionFunction($weak['candidateBStepView']), 'at'],
    [new \ReflectionFunction($weak['candidateBRouteView']), 'steps'],
    [new \ReflectionFunction($weak['candidateBAssemblyView']), 'supportedRoutes'],
];
$f3AllMarked = true;
foreach ($f3SensitiveTargets as [$rfn, $pname]) {
    if (!$hasSensitiveAttr($rfn, $pname)) {
        $f3AllMarked = false;
        break;
    }
}
$check($hArea, 'f3-reflection-all-transitive-sensitive-parameters-marked', $f3AllMarked);

$zeroWarnings('f3-weak-dto-and-view-validations', static function () use ($weak, $expectCore, $hArea, $candBBtcAsm, $weakCanary, $assertTraceCleanFor): void {
    // Weak-caller BitcoinAdmittedRequest & BitcoinPublicAddressResult F3 rejections (no int->string coercion, no bad path).
    $expectCore($hArea, 'f3-weak-btcAdmittedRequest-rejects-int-xpub', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])(12345, [0]));
    $expectCore($hArea, 'f3-weak-btcAdmittedRequest-rejects-empty-xpub', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])('', [0]));
    $expectCore($hArea, 'f3-weak-btcAdmittedRequest-rejects-stdClass-path', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])('xpub-ok', [new \stdClass()]));
    $expectCore($hArea, 'f3-weak-btcAdmittedRequest-rejects-empty-path', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])('xpub-ok', []));
    $expectCore($hArea, 'f3-weak-btcAdmittedRequest-rejects-negative-coord', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])('xpub-ok', [-1]));
    $expectCore($hArea, 'f3-weak-btcAdmittedRequest-rejects-hardened-coord', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])('xpub-ok', [0x80000000]));
    $expectCore($hArea, 'f3-weak-btcAdmittedRequest-rejects-assoc-path', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])('xpub-ok', ['a' => 0]));
    $expectCore($hArea, 'f3-weak-btcAdmittedRequest-rejects-numeric-string-coord', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])('xpub-ok', ['0']));

    $expectCore($hArea, 'f3-weak-btcResult-rejects-int-address', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcResultNew'])(12345, [0]));
    $expectCore($hArea, 'f3-weak-btcResult-rejects-empty-address', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcResultNew'])('', [0]));
    $expectCore($hArea, 'f3-weak-btcResult-rejects-stdClass-path', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcResultNew'])('addr-ok', [new \stdClass()]));
    $expectCore($hArea, 'f3-weak-btcResult-rejects-numeric-string-coord', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcResultNew'])('addr-ok', ['0']));
    $expectCore($hArea, 'f3-weak-btcResult-rejects-hardened-coord', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcResultNew'])('addr-ok', [0x80000000]));

    // Inspection View structural validations (Candidate A & Candidate B).
    $expectCore($hArea, 'f3-candA-stepView-rejects-assoc-at', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new StepInspectionView(['a' => 'b'], 'cap', 'owned', 'PUBLIC_ONLY', false, [], [], [], [], []));
    $expectCore($hArea, 'f3-candA-stepView-rejects-empty-at-segment', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new StepInspectionView([''], 'cap', 'owned', 'PUBLIC_ONLY', false, [], [], [], [], []));
    $expectCore($hArea, 'f3-candA-routeView-rejects-stepCount-mismatch', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new RouteInspectionView('k', 'n', 'p', 'b', 'r', 2, [], []));
    $expectCore($hArea, 'f3-candA-routeView-rejects-assoc-steps', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new RouteInspectionView('k', 'n', 'p', 'b', 'r', 1, ['s' => new StepInspectionView(['s'], 'c', 'owned', 'PUBLIC_ONLY', false, [], [], [], [], [])], []));
    $expectCore($hArea, 'f3-candA-asmView-rejects-assoc-supportedRoutes', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new AssemblyInspectionView('p', 'r', 'PUBLIC_ONLY', 'd', null, ['a' => 'mainnet/p2pkh'], [], []));
    $expectCore($hArea, 'f3-candA-asmView-rejects-int-route-key', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new AssemblyInspectionView('p', 'r', 'PUBLIC_ONLY', 'd', null, [], [], [0 => new RouteInspectionView('k', 'n', 'p', 'b', 'r', 0, [], [])]));

    $expectCore($hArea, 'f3-candB-stepView-rejects-assoc-at', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new BitcoinStepInspectionView(['a' => 'b'], 'cap', 'owned', []));
    $expectCore($hArea, 'f3-candB-stepView-rejects-empty-at-segment', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new BitcoinStepInspectionView([''], 'cap', 'owned', []));
    $expectCore($hArea, 'f3-candB-routeView-rejects-stepCount-mismatch', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new BitcoinRouteInspectionView('k', 'n', 'p', 2, []));
    $expectCore($hArea, 'f3-candB-routeView-rejects-assoc-steps', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new BitcoinRouteInspectionView('k', 'n', 'p', 1, ['s' => new BitcoinStepInspectionView(['s'], 'c', 'owned', [])]));
    $expectCore($hArea, 'f3-candB-asmView-rejects-assoc-supportedRoutes', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new BitcoinAssemblyInspectionView('r', 'd', ['a' => 'mainnet/p2pkh'], [], []));
    $expectCore($hArea, 'f3-candB-asmView-rejects-int-route-key', CoreFailureReason::INVALID_DEFINITION,
        static fn () => new BitcoinAssemblyInspectionView('r', 'd', [], [], [0 => new BitcoinRouteInspectionView('k', 'n', 'p', 0, [])]));

    // Transitive weak-caller trace redaction on candidateBDerivePublic & Bitcoin DTOs.
    $exCandBWeak = $expectCore($hArea, 'f3-weak-candB-derivePublic-canary-owned', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['candidateBDerivePublic'])($candBBtcAsm, $weakCanary, [0], 'mainnet', 123));
    $assertTraceCleanFor($exCandBWeak, [$weakCanary], 'f3-weak-candB-derivePublic-trace-clean');

    $exBtcReqCanary = $expectCore($hArea, 'f3-weak-btcAdmittedRequest-canary-owned', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcAdmittedRequestNew'])($weakCanary, [new \stdClass()]));
    $assertTraceCleanFor($exBtcReqCanary, [$weakCanary], 'f3-weak-btcAdmittedRequest-trace-clean');

    $exBtcResCanary = $expectCore($hArea, 'f3-weak-btcResult-canary-owned', CoreFailureReason::MALFORMED_INPUT,
        static fn () => ($weak['btcResultNew'])($weakCanary, [new \stdClass()]));
    $assertTraceCleanFor($exBtcResCanary, [$weakCanary], 'f3-weak-btcResult-trace-clean');
});

// F-4: BoundRoute::fromVerifiedCatalogue() template-cache hit enforces maxExpandedNodesPerRoute & maxOccurrenceDepth!
$f4SubCache = [];
$f4TplCache = [];
$f4Budget = 0;
$f4MainRoute = BoundRoute::fromVerifiedCatalogue($hardCatalogue, $rbSpec, $hardWiring, AssemblyLimits::defaultLimits(), $f4Budget, $f4SubCache, $f4TplCache);
$f4TestnetSpec = new RouteSpec('testnet', 'p2pkh', 'public-address', 'public-address', [['at' => ['encode'], 'composition' => 'p2pkh-address']]);

$f4TightNodesLimits = AssemblyLimits::fromValues(32, 64, count($f4MainRoute->nodes) - 1, 512, 16);
$f4BudgetBeforeNodes = $f4Budget;
$expectCore($hArea, 'f4-template-cache-hit-enforces-maxExpandedNodesPerRoute', CoreFailureReason::INVALID_DEFINITION,
    static function () use ($hardCatalogue, $f4TestnetSpec, $hardWiring, $f4TightNodesLimits, &$f4Budget, &$f4SubCache, &$f4TplCache): void {
        BoundRoute::fromVerifiedCatalogue($hardCatalogue, $f4TestnetSpec, $hardWiring, $f4TightNodesLimits, $f4Budget, $f4SubCache, $f4TplCache);
    }, 'resource-limit-exceeded');
$check($hArea, 'f4-template-cache-hit-maxNodes-budget-unchanged', $f4Budget === $f4BudgetBeforeNodes);

$f4TightDepthLimits = AssemblyLimits::fromValues(32, 64, 128, 512, 1);
$expectCore($hArea, 'f4-template-cache-hit-enforces-maxOccurrenceDepth', CoreFailureReason::INVALID_DEFINITION,
    static function () use ($hardCatalogue, $f4TestnetSpec, $hardWiring, $f4TightDepthLimits, &$f4Budget, &$f4SubCache, &$f4TplCache): void {
        BoundRoute::fromVerifiedCatalogue($hardCatalogue, $f4TestnetSpec, $hardWiring, $f4TightDepthLimits, $f4Budget, $f4SubCache, $f4TplCache);
    }, 'resource-limit-exceeded');
$check($hArea, 'f4-template-cache-hit-maxDepth-budget-unchanged', $f4Budget === $f4BudgetBeforeNodes);

// Zero-step leaf template cache hit must also enforce maxOccurrenceDepth (3 > 2)!
$f4ZeroCat = VerifiedFlowCatalogue::fromPack($zeroLeafPack, AssemblyLimits::fromValues(10, 10, 10, 10, 3));
$f4ZeroSub = [];
$f4ZeroTpl = [];
$f4ZeroBudget = 0;
$f4ZeroSpec = new RouteSpec('mainnet', 'p2pkh', 'root-f', 'root-c');
BoundRoute::fromVerifiedCatalogue($f4ZeroCat, $f4ZeroSpec, $depthOnlyWiring, AssemblyLimits::fromValues(10, 10, 10, 10, 3), $f4ZeroBudget, $f4ZeroSub, $f4ZeroTpl);
$expectCore($hArea, 'f4-zero-step-leaf-template-cache-hit-enforces-maxOccurrenceDepth', CoreFailureReason::INVALID_DEFINITION,
    static function () use ($f4ZeroCat, $f4ZeroSpec, $depthOnlyWiring, &$f4ZeroBudget, &$f4ZeroSub, &$f4ZeroTpl): void {
        BoundRoute::fromVerifiedCatalogue($f4ZeroCat, $f4ZeroSpec, $depthOnlyWiring, AssemblyLimits::fromValues(10, 10, 10, 10, 2), $f4ZeroBudget, $f4ZeroSub, $f4ZeroTpl);
    }, 'resource-limit-exceeded');

// F-5: validateIdentifier() & ProtocolNetworkDefinition::fromSchema() aligned with README.md#project-identifier-convention.
foreach (['revisão', 'krokŠ', 'Left-2', 'a_b-1', 'ÀÖØöøſ'] as $validId) {
    $check($hArea, "f5-accepts-valid-identifier-$validId", CandidateA\validateIdentifier($validId) === $validId);
    $netUtf8 = ProtocolNetworkDefinition::fromSchema($f1Schema, $validId, ['tag' => 'ok']);
    $check($hArea, "f5-fromSchema-accepts-valid-identifier-$validId", $netUtf8->identifier === $validId);
}
foreach ([
    'dot' => 'bad.dot',
    'combining-mark' => "revisa\xcc\x83o",
    'invalid-utf8' => "\xff",
    'leading-digit' => '2left',
    'leading-dash' => '-left',
    'leading-underscore' => '_left',
    'multiply-sign-u00d7' => "bad\xc3\x97id",
    'divide-sign-u00f7' => "bad\xc3\xb7id",
    'empty' => '',
] as $badLbl => $badId) {
    $expectCore($hArea, "f5-rejects-invalid-identifier-$badLbl", CoreFailureReason::INVALID_DEFINITION,
        static fn () => CandidateA\validateIdentifier($badId), 'invalid-identifier');
    $expectCore($hArea, "f5-fromSchema-rejects-invalid-identifier-$badLbl", CoreFailureReason::INVALID_DEFINITION,
        static fn () => ProtocolNetworkDefinition::fromSchema($f1Schema, $badId, ['tag' => 'ok']), 'invalid-network-identifier');
}

// F-6: ProtocolPack::__construct() deep-detaches $flows and strictly validates $routeSpecs.
$f6StepAlias = 's1';
$f6Flows = [[
    'id' => 'f1-flow',
    'contract' => 'f1-pub-c',
    'steps' => [[
        'id' => &$f6StepAlias,
        'capability' => 'pub-cap-ok',
        'inputs' => [],
        'parameters' => ['tag' => ['from' => ['parameter' => 'network'], 'field' => 'tag']],
    ]],
    'outputs' => ['out' => ['step' => &$f6StepAlias, 'output' => 'out']],
]];
$f6DetachedPack = new ProtocolPack(
    'f6proto', 'r1', SecurityTier::PUBLIC_ONLY, $f1Schema, [$f1Net],
    [$f1PubControlPack->capabilities['pub-cap-ok']], $f1PubControlPack->contracts, [], $f6Flows,
    [new RouteSpec('net', 'p', 'f1-flow', 'f1-pub-c')],
    ['sha256' => Packs\Sha256Provider::class],
);
$f6StepAlias = 'TAMPERED';
$check($hArea, 'f6-protocolPack-flows-strip-amp-references',
    $f6DetachedPack->flows[0]['steps'][0]['id'] === 's1'
    && $f6DetachedPack->flows[0]['outputs']['out']['step'] === 's1');

$expectCore($hArea, 'f6-protocolPack-flows-rejects-object', CoreFailureReason::INVALID_DEFINITION,
    static fn () => new ProtocolPack(
        'f6proto', 'r1', SecurityTier::PUBLIC_ONLY, $f1Schema, [$f1Net],
        [$f1PubControlPack->capabilities['pub-cap-ok']], $f1PubControlPack->contracts, [],
        [['id' => 'f1-flow', 'obj' => new \stdClass()]],
        [new RouteSpec('net', 'p', 'f1-flow', 'f1-pub-c')],
        ['sha256' => Packs\Sha256Provider::class],
    ), 'non-data-value');
$expectCore($hArea, 'f6-protocolPack-routeSpecs-rejects-empty', CoreFailureReason::INVALID_DEFINITION,
    static fn () => new ProtocolPack(
        'f6proto', 'r1', SecurityTier::PUBLIC_ONLY, $f1Schema, [$f1Net],
        [$f1PubControlPack->capabilities['pub-cap-ok']], $f1PubControlPack->contracts, [],
        $f1PubControlPack->flows, [],
        ['sha256' => Packs\Sha256Provider::class],
    ), 'routes-not-nonempty-list');
$expectCore($hArea, 'f6-protocolPack-routeSpecs-rejects-assoc', CoreFailureReason::INVALID_DEFINITION,
    static fn () => new ProtocolPack(
        'f6proto', 'r1', SecurityTier::PUBLIC_ONLY, $f1Schema, [$f1Net],
        [$f1PubControlPack->capabilities['pub-cap-ok']], $f1PubControlPack->contracts, [],
        $f1PubControlPack->flows, ['k' => new RouteSpec('net', 'p', 'f1-flow', 'f1-pub-c')],
        ['sha256' => Packs\Sha256Provider::class],
    ), 'routes-not-nonempty-list');
$expectCore($hArea, 'f6-protocolPack-routeSpecs-rejects-non-RouteSpec', CoreFailureReason::INVALID_DEFINITION,
    static fn () => new ProtocolPack(
        'f6proto', 'r1', SecurityTier::PUBLIC_ONLY, $f1Schema, [$f1Net],
        [$f1PubControlPack->capabilities['pub-cap-ok']], $f1PubControlPack->contracts, [],
        $f1PubControlPack->flows, [new \stdClass()],
        ['sha256' => Packs\Sha256Provider::class],
    ), 'invalid-route-spec');


// =========================================================================
// 9. STRUCTURAL @internal & SEALED VISIBILITY AUDIT (ReflectionClass)
// =========================================================================

$sealedClasses = [
    ProtocolAssembly::class,
    BoundRoute::class,
    VerifiedFlowCatalogue::class,
    GenericProviderWiring::class,
    ProtocolNetworkDefinition::class,
    AssemblyLimits::class,
    BitcoinPublicAddressAssembly::class,
    BitcoinNetworkDefinitions::class,
    BitcoinProviderWiring::class,
];
foreach ($sealedClasses as $cls) {
    $ref = new \ReflectionClass($cls);
    $ctor = $ref->getConstructor();
    $short = $ref->getShortName();
    $check('structural_sealing', "private-constructor-on-{$short}", $ctor !== null && $ctor->isPrivate());

    $badMethods = [];
    foreach ($ref->getMethods(\ReflectionMethod::IS_PUBLIC) as $m) {
        $doc = $m->getDocComment() ?: '';
        if (stripos($doc, '@internal') !== false) {
            $badMethods[] = $m->getName() . '(@internal)';
        }
        if (preg_match('/(Control|RawPlan|Internal|Unchecked|IndexingMode)/i', $m->getName()) === 1) {
            $badMethods[] = $m->getName() . '(backdoor-name)';
        }
    }
    $check('structural_sealing', "zero-internal-or-backdoor-public-methods-on-{$short}", $badMethods === []);
}

// DirectFrameExecutor must have ONLY execute(BoundRoute ...) — zero executeRawPlan!
$refExec = new \ReflectionClass(DirectFrameExecutor::class);
$execMethods = array_map(static fn (\ReflectionMethod $m): string => $m->getName(), $refExec->getMethods(\ReflectionMethod::IS_PUBLIC));
$check('structural_sealing', 'DirectFrameExecutor-exposes-only-execute-on-BoundRoute',
    $execMethods === ['execute']
);

// Verify ProtocolAssembly retains zero setup-only descriptors/packs/closures after verification!
$refAsmCaps = new \ReflectionProperty(ProtocolAssembly::class, 'capabilities');
$retainedCaps = $refAsmCaps->getValue($candABtcAsm);
$onlyRuntimeCaps = is_array($retainedCaps) && $retainedCaps !== [];
$zeroRetainedClosures = true;
if (is_array($retainedCaps)) {
    foreach ($retainedCaps as $rc) {
        if (!$rc instanceof CandidateA\RuntimeCapability) {
            $onlyRuntimeCaps = false;
        } elseif ($rc->handler instanceof \Closure || $rc->outputValidator instanceof \Closure) {
            $zeroRetainedClosures = false;
        }
    }
}
$check('structural_sealing', 'ProtocolAssembly-retains-only-lean-RuntimeCapability-zero-closures',
    $onlyRuntimeCaps && $zeroRetainedClosures
);

// =========================================================================
// 10. FAIR 200-SAMPLE SETUP (COLD + WARM-PACK) & 10,000-OP RUNTIME BENCHMARKS
// =========================================================================

$c5Env = new C5LabEnvironmentCheck();
$coreEnv = new EnvironmentCheck(['php-64bit' => true]);

// Pre-built immutable shipped packs for warm-pack fromPack() measurements.
$shippedPackM07 = buildBitcoinM07Pack();
$shippedPackTaproot = buildBitcoinM07TaprootPack();
$shippedPackBch = buildBchCashAddrPack();
$shippedPackMonero = buildMoneroXmrPack();

$setupBenchModes = [
    'c6-baseline-m07-6routes' => static fn (): ShippedAssemblyV6 => ShippedAssemblyV6::buildShipped(
        C5ProviderWiring::forM07($c6M07Entries(), $c5Env),
    ),
    'candidate-a-warm-pack-bitcoin-m07-6routes' => static fn (): ProtocolAssembly => ProtocolAssembly::fromPack(
        $shippedPackM07,
        defaultBitcoinM07Wiring([], $coreEnv),
    ),
    'candidate-a-cold-bitcoin-m07-6routes' => static fn (): ProtocolAssembly => ProtocolAssembly::fromPack(
        buildBitcoinM07Pack(),
        defaultBitcoinM07Wiring([], $coreEnv),
    ),
    'candidate-a-warm-pack-bitcoin-m07-taproot-8routes' => static fn (): ProtocolAssembly => ProtocolAssembly::fromPack(
        $shippedPackTaproot,
        defaultBitcoinTaprootWiring([], $coreEnv),
    ),
    'candidate-a-cold-bitcoin-m07-taproot-8routes' => static fn (): ProtocolAssembly => ProtocolAssembly::fromPack(
        buildBitcoinM07TaprootPack(),
        defaultBitcoinTaprootWiring([], $coreEnv),
    ),
    'candidate-a-warm-pack-bch-cashaddr-2routes' => static fn (): ProtocolAssembly => ProtocolAssembly::fromPack(
        $shippedPackBch,
        defaultBchWiring([], $coreEnv),
    ),
    'candidate-a-cold-bch-cashaddr-2routes' => static fn (): ProtocolAssembly => ProtocolAssembly::fromPack(
        buildBchCashAddrPack(),
        defaultBchWiring([], $coreEnv),
    ),
    'candidate-a-warm-pack-monero-xmr-6routes' => static fn (): ProtocolAssembly => ProtocolAssembly::fromPack(
        $shippedPackMonero,
        defaultMoneroWiring([], $coreEnv),
    ),
    'candidate-a-cold-monero-xmr-6routes' => static fn (): ProtocolAssembly => ProtocolAssembly::fromPack(
        buildMoneroXmrPack(),
        defaultMoneroWiring([], $coreEnv),
    ),
    'candidate-b-bitcoin-m07-6routes' => static fn (): BitcoinPublicAddressAssembly => BitcoinPublicAddressAssembly::buildM07(
        BitcoinProviderWiring::defaultLabM07($coreEnv),
    ),
    'candidate-b-bitcoin-m07-taproot-8routes' => static fn (): BitcoinPublicAddressAssembly => BitcoinPublicAddressAssembly::buildM07WithTaproot(
        BitcoinProviderWiring::defaultLabTaproot($coreEnv),
    ),
];

$setupStats = [];
$setupTimes = [];
foreach ($setupBenchModes as $name => $buildFn) {
    // Warmup once
    $warm = $buildFn();
    unset($warm);

    memory_reset_peak_usage();
    $baseMem = memory_get_usage(false);
    $built = $buildFn();
    $retained = memory_get_usage(false) - $baseMem;
    $peak = memory_get_peak_usage(false) - $baseMem;
    unset($built);

    $setupStats[$name] = [
        'peak_B' => $peak,
        'retained_B' => $retained,
    ];
    $setupTimes[$name] = [];
}

// 200 interleaved samples (forward/reverse alternating to cancel GC/cache drift).
$modeNames = array_keys($setupBenchModes);
$modeCount = count($modeNames);
for ($i = 0; $i < 200; ++$i) {
    $order = ($i % ($modeCount * 2) < $modeCount) ? $modeNames : array_reverse($modeNames);
    for ($j = 0; $j < $modeCount; ++$j) {
        $name = $order[($i + $j) % $modeCount];
        $t0 = hrtime(true);
        $built = $setupBenchModes[$name]();
        $elapsed = hrtime(true) - $t0;
        unset($built);
        $setupTimes[$name][] = $elapsed;
    }
}

foreach ($setupTimes as $name => $samples) {
    sort($samples);
    $p95Ns = (int) $samples[189];
    $crossings = [];
    if ($p95Ns >= 2_000_000) {
        $crossings[] = 'p95>=2ms';
    }
    if ($setupStats[$name]['peak_B'] >= 131072) {
        $crossings[] = 'peak>=128KiB';
    }
    $setupStats[$name] += [
        'median_us' => round(($samples[99] + $samples[100]) / 2000, 2),
        'p95_us' => round($p95Ns / 1000, 2),
        'p95_ns' => $p95Ns,
        'within_2ms_128KiB' => $crossings === [],
        'crossings' => $crossings,
    ];
}

// Assert Candidate A warm-pack (ALL 4 packs including 8-route Taproot & 6-route Monero!), cold BCH 2-route,
// and honest declarative cold Candidate B (6 & 8 routes) stay strictly within < 2 ms p95 / < 128 KiB peak.
foreach ([
    'candidate-a-warm-pack-bitcoin-m07-6routes',
    'candidate-a-warm-pack-bitcoin-m07-taproot-8routes',
    'candidate-a-warm-pack-bch-cashaddr-2routes',
    'candidate-a-cold-bch-cashaddr-2routes',
    'candidate-a-warm-pack-monero-xmr-6routes',
    'candidate-b-bitcoin-m07-6routes',
    'candidate-b-bitcoin-m07-taproot-8routes',
] as $strictName) {
    $check('benchmarks', "{$strictName}-within-2ms-and-128KiB", $setupStats[$strictName]['within_2ms_128KiB']);
}
// Cold Candidate A (reconstructing full ProtocolPack object graph + verifying in one call) stays well under < 2 ms p95;
// peak crossing (>128 KiB on 6/8-route cold pack construction) is transparently recorded in $setupStats[$name]['crossings'].
foreach ([
    'candidate-a-cold-bitcoin-m07-6routes',
    'candidate-a-cold-bitcoin-m07-taproot-8routes',
    'candidate-a-cold-monero-xmr-6routes',
] as $coldName) {
    $check('benchmarks', "{$coldName}-within-2ms-p95", $setupStats[$coldName]['p95_ns'] < 2_000_000);
}
$check('benchmarks', 'c6-baseline-m07-6routes-recorded', isset($setupStats['c6-baseline-m07-6routes']['p95_ns']));

// Runtime 10,000-op comparison: C6 Baseline 1A vs. Candidate A vs. Candidate B!
$rtOps = 10000;
$rtStats = [];
$c6Mainnet = $c6Defs->get('mainnet');
$benchReqBtc = ['extendedPublicKey' => 'xpub-bench-10k', 'relativePath' => [0, 1]];
$benchReqXmr = [
    'privateViewKey' => $privView32,
    'publicSpendKey' => $spendKey32,
    'major' => 3,
    'minor' => 42,
];

$rtWorkloads = [
    'c6-baseline-1A-p2pkh' => static fn (): mixed => $c6Asm->derivePublic('xpub-bench-10k', [0, 1], $c6Mainnet, 'p2pkh'),
    'c6-baseline-1A-p2sh-p2wpkh' => static fn (): mixed => $c6Asm->derivePublic('xpub-bench-10k', [0, 1], $c6Mainnet, 'p2sh-p2wpkh'),
    'c6-baseline-1A-p2wpkh' => static fn (): mixed => $c6Asm->derivePublic('xpub-bench-10k', [0, 1], $c6Mainnet, 'p2wpkh'),
    'candidate-a-p2pkh' => static fn (): mixed => $candABtcAsm->execute('mainnet', 'p2pkh', $benchReqBtc),
    'candidate-a-p2sh-p2wpkh' => static fn (): mixed => $candABtcAsm->execute('mainnet', 'p2sh-p2wpkh', $benchReqBtc),
    'candidate-a-p2wpkh' => static fn (): mixed => $candABtcAsm->execute('mainnet', 'p2wpkh', $benchReqBtc),
    'candidate-a-p2tr' => static fn (): mixed => $candATaproot->execute('mainnet', 'p2tr', $benchReqBtc),
    'candidate-a-monero-subaddress' => static fn (): mixed => $candAMonero->execute('xmr-mainnet', 'subaddress', $benchReqXmr),
    'candidate-b-p2pkh' => static fn (): mixed => $candBBtcAsm->derivePublic('xpub-bench-10k', [0, 1], 'mainnet', 'p2pkh'),
    'candidate-b-p2sh-p2wpkh' => static fn (): mixed => $candBBtcAsm->derivePublic('xpub-bench-10k', [0, 1], 'mainnet', 'p2sh-p2wpkh'),
    'candidate-b-p2wpkh' => static fn (): mixed => $candBBtcAsm->derivePublic('xpub-bench-10k', [0, 1], 'mainnet', 'p2wpkh'),
    'candidate-b-p2tr' => static fn (): mixed => $candBTaproot->derivePublic('xpub-bench-10k', [0, 1], 'mainnet', 'p2tr'),
];

foreach ($rtWorkloads as $wName => $fn) {
    // Warmup 100 ops
    for ($w = 0; $w < 100; ++$w) {
        $fn();
    }
    $t0 = hrtime(true);
    for ($i = 0; $i < $rtOps; ++$i) {
        $fn();
    }
    $elapsedNs = hrtime(true) - $t0;
    $rtStats[$wName] = [
        'ops' => $rtOps,
        'total_ms' => round($elapsedNs / 1_000_000, 2),
        'ns_per_op' => round($elapsedNs / $rtOps, 1),
    ];
}
$check('benchmarks', 'runtime-10k-workloads-completed', count($rtStats) === count($rtWorkloads));

echo json_encode([
    'php' => PHP_VERSION,
    'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'zend_exception_ignore_args' => (bool) ini_get('zend.exception_ignore_args'),
    'probe' => 'm05-fitness-candidates-a-vs-b',
    'checks_passed' => count($passed),
    'checks_by_area' => $counts,
    'core_purity_forbidden_matches' => $matchCount,
    'setup_200_samples' => $setupStats,
    'runtime_10k_ops' => $rtStats,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
