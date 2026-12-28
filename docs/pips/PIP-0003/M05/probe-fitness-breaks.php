<?php
declare(strict_types=1);

// Offline M05/Fitness Deliverable 1 — Live Destructive Counter-Proofs Against Unmodified C1–C6.
// Empirically triggers and verifies all 7 architectural fault lines (B-F1 through B-F7):
//   B-F1: C2 closed authoring contracts, closed capabilities, and hardcoded 4-field projection gate
//   B-F2: ImmutableNetworkDefinition Bitcoin lock-in (Monero, Taproot p2tr, CashAddr all rejected)
//   B-F3: C3 BoundedLineageChecker silent lineage erasure in default branch & single-origin SemanticFact
//   B-F4: C5/C6 closed dispatch monolith, 33B/20B lock-in, uint31 BIP32 lock-in & closed 12-entry metadata
//   B-F5: Assembly single-contract lock-in & CP-09 watch-only privateViewKey blind spot
//   B-F6: Live byte-level decomposition of M07 setup peak & 8-route Taproot-scale memory overflow check
//   B-F7: Live PHP @internal visibility bypass proof from a completely separate namespace (ExternalConsumerAttack)

namespace ExternalConsumerAttack {
    use M05C2Lab\ProbeCapabilityNode;
    use M05C2Lab\ProbeOutputOrigin;
    use M05C2Lab\ProbeRootInput;
    use M05C3Lab\ImmutableNetworkDefinition as Network;
    use M05C5Lab\NetworkDefinitions;
    use M05C5Lab\ProviderWiring;
    use M05C5Lab\QualificationCatalogue;
    use M05C6Lab\BoundRoutePlan;
    use M05C6Lab\C6FailureReason;
    use M05C6Lab\C6PointAdditionOutcome;
    use M05C6Lab\C6PrimitivesException;
    use M05C6Lab\DirectNodeFrameExecutor;
    use M05C6Lab\ShippedAssemblyV6;
    use M05C6Lab\UncheckedRouteArrayPlan;

    /**
     * Runs completely outside M05C5Lab / M05C6Lab to prove PHP does NOT enforce @internal docblocks.
     */
    final class InternalBypassProver
    {
        /** @return array<string, bool> */
        public static function executeAllBypasses(ProviderWiring $wiringM07, Network $mainnet): array
        {
            $results = [];

            // 1. NetworkDefinitions::fromEntriesInternal() (@internal)
            $injectedDefs = NetworkDefinitions::fromEntriesInternal([
                QualificationCatalogue::signetEntries(),
            ]);
            $results['fromEntriesInternal'] = $injectedDefs->get('signet')->identifier === 'signet';

            // 2. BoundRoutePlan::unoptedZeroNodeControl() (negative control exposed publicly)
            $unopted = BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', [], '1A');
            $results['unoptedZeroNodeControl'] = $unopted->nodes === [] && $unopted->zeroNodeOptIn === false;

            // 3. DirectNodeFrameExecutor::executeRawPlan() (@internal)
            $rawNode = new ProbeCapabilityNode(
                ['raw-bypass'],
                'sha256',
                ['bytes' => new ProbeRootInput('bytes')],
                [],
            );
            $rawOutputs = ['digest' => new ProbeOutputOrigin(['raw-bypass'], 'digest')];
            $rawOut = DirectNodeFrameExecutor::executeRawPlan(
                [$rawNode],
                $rawOutputs,
                false,
                ['bytes' => 'external-bypass-payload'],
                [],
                $wiringM07,
                [],
                $mainnet,
                'p2pkh',
            );
            $results['executeRawPlan'] = isset($rawOut['digest']) && is_string($rawOut['digest']) && strlen($rawOut['digest']) === 32;

            // 4. UncheckedRouteArrayPlan (publicly instantiable negative control)
            $unchecked = new UncheckedRouteArrayPlan([
                'nodes' => [$rawNode],
                'outputs' => $rawOutputs,
            ]);
            $uncheckedOut = $unchecked->invokeDirect(
                ['bytes' => 'external-unchecked-payload'],
                [],
                $wiringM07,
                $mainnet,
                'p2pkh',
            );
            $results['UncheckedRouteArrayPlan'] = isset($uncheckedOut['digest']) && is_string($uncheckedOut['digest']) && strlen($uncheckedOut['digest']) === 32;

            // 5. C6PointAdditionOutcome::compressedPublicKeyAsInvalidChild() (rejected 3.2B control exposed publicly)
            $bypassed32A = false;
            try {
                C6PointAdditionOutcome::confirmedInfinity()->compressedPublicKeyAsInvalidChild();
            } catch (C6PrimitivesException $e) {
                $bypassed32A = $e->reason === C6FailureReason::INVALID_CHILD;
            }
            $results['compressedPublicKeyAsInvalidChild'] = $bypassed32A;

            // 6. ShippedAssemblyV6::buildShippedWithIndexingMode(..., false) (@internal per-route mode)
            $perRouteAsm = ShippedAssemblyV6::buildShippedWithIndexingMode($wiringM07, '1A', false);
            $results['buildShippedWithIndexingMode'] = count($perRouteAsm->supportedRoutes) === 6;

            return $results;
        }
    }
}

namespace M05FitnessBreaks {
    use ExternalConsumerAttack\InternalBypassProver;
    use M05C2Lab\ProbeCapabilityNode;
    use M05C2Lab\ProbeFieldProjection;
    use M05C2Lab\ProbeOriginBuild;
    use M05C2Lab\ProbeOutputOrigin;
    use M05C2Lab\ProbeRootInput;
    use M05C2Lab\ProbeRootParameter;
    use M05C2Lab\Rejected;
    use M05C3Lab\BoundedLineageChecker;
    use M05C3Lab\ImmutableNetworkDefinition as Network;
    use M05C3Lab\SemanticFact;
    use M05C3Lab\SemanticRejected;
    use M05C5Lab\LabEnvironmentCheck;
    use M05C5Lab\NetworkDefinitions;
    use M05C5Lab\PairedCatalogueSelector;
    use M05C5Lab\PlanProvenance;
    use M05C5Lab\ProviderWiring;
    use M05C5Lab\ProvisioningException;
    use M05C5Lab\QualificationCatalogue;
    use M05C5Lab\ShippedCatalogues;
    use M05C6Lab\AssemblyLimits;
    use M05C6Lab\BoundRoutePlan;
    use M05C6Lab\C6FailureReason;
    use M05C6Lab\C6PointAdditionOutcome;
    use M05C6Lab\C6PrimitivesException;
    use M05C6Lab\CapabilityOp;
    use M05C6Lab\DirectNodeFrameExecutor;
    use M05C6Lab\LabC6Base58CheckProvider;
    use M05C6Lab\LabC6HmacSha512Provider;
    use M05C6Lab\LabC6PublicPointOperationsProvider;
    use M05C6Lab\LabC6Ripemd160Provider;
    use M05C6Lab\LabC6SegwitV0EncoderProvider;
    use M05C6Lab\LabC6Sha256Provider;
    use M05C6Lab\ShippedAssemblyV6;
    use const M05C6Lab\CAPABILITY_OWNERSHIP_METADATA;
    use function M05C2Lab\contracts;
    use function M05C2Lab\indexFlow;
    use function M05C2Lab\resolvePlan;
    use function M05C2Lab\resolveSource;
    use function M05C2Lab\selectedFlow;
    use function M05C2Lab\signature;
    use function M05C3Lab\semanticCatalogue;
    use function M05C4Entry\bindAdmitNetworkParameter;
    use function M05C4Entry\c4RouteCatalogue;
    use function M05C5Lab\canonicalTargetsDigest;
    use function M05C5Lab\collectOccurrenceCompositionMap;
    use function M05C5Lab\defaultProviderEntries;
    use function M05C5Lab\exactCatalogueDigestFromIndexedFlows;
    use function M05C5Lab\verifyPublicEntryDescriptorForSelections;
    use function M05C5Lab\verifyReachedSubcompositionsForRoot;
    use function M05C6Lab\enforceExpansionLimits;
    use function M05C6Lab\validatePathCoordinate;

    require_once __DIR__ . '/c6-lab/sizing-zero-node-models.php';

    $checksPassed = 0;
    $breaksConfirmed = [];
    $countsByGroup = [
        'B-F1' => 0,
        'B-F2' => 0,
        'B-F3' => 0,
        'B-F4' => 0,
        'B-F5' => 0,
        'B-F6' => 0,
        'B-F7' => 0,
    ];

    $confirmBreak = static function (string $group, string $label, bool $ok, string $evidence = '') use (&$checksPassed, &$breaksConfirmed, &$countsByGroup): void {
        if (!$ok) {
            throw new \LogicException("[$group] Break counter-proof failed: $label ($evidence)");
        }
        ++$checksPassed;
        ++$countsByGroup[$group];
        $breaksConfirmed[] = [
            'group' => $group,
            'id' => $label,
            'evidence' => $evidence,
        ];
    };

    $expectRejected = static function (string $group, string $label, string $expectedReason, callable $fn) use ($confirmBreak): void {
        try {
            $fn();
        } catch (Rejected $e) {
            $confirmBreak(
                $group,
                $label,
                $e->reason === $expectedReason,
                "Rejected(reason='{$e->reason}')",
            );
            return;
        }
        throw new \LogicException("[$group] $label unexpectedly succeeded (expected Rejected '$expectedReason')");
    };

    $expectSemanticRejected = static function (string $group, string $label, string $expectedReason, callable $fn) use ($confirmBreak): void {
        try {
            $fn();
        } catch (SemanticRejected $e) {
            $confirmBreak(
                $group,
                $label,
                $e->reason === $expectedReason,
                "SemanticRejected(reason='{$e->reason}')",
            );
            return;
        }
        throw new \LogicException("[$group] $label unexpectedly succeeded (expected SemanticRejected '$expectedReason')");
    };

    $expectC6 = static function (string $group, string $label, C6FailureReason $expectedReason, callable $fn, ?string $expectedDetail = null) use ($confirmBreak): void {
        try {
            $fn();
        } catch (C6PrimitivesException $e) {
            $ok = $e->reason === $expectedReason && ($expectedDetail === null || $e->setupDetail === $expectedDetail);
            $confirmBreak(
                $group,
                $label,
                $ok,
                "C6PrimitivesException(reason='{$e->reason->value}', detail=" . var_export($e->setupDetail, true) . ')',
            );
            return;
        }
        throw new \LogicException("[$group] $label unexpectedly succeeded (expected C6PrimitivesException '{$expectedReason->value}')");
    };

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
    $wiringM07 = ProviderWiring::forM07($c6M07Entries());
    $shippedDefs = NetworkDefinitions::shipped();
    $mainnet = $shippedDefs->get('mainnet');

    // =====================================================================
    // BREAK GROUP 1 (B-F1): C2 Closed Authoring & Hardcoded 4-Field Projection
    // =====================================================================

    // 1.1 selectedFlow() rejects Monero contract 'monero-standard' with unknown-contract.
    $expectRejected('B-F1', 'selectedFlow-rejects-monero-standard-contract', 'unknown-contract', static function (): void {
        selectedFlow([
            'id' => 'xmr-standard',
            'contract' => 'monero-standard',
            'steps' => [[
                'id' => 'encode',
                'capability' => 'monero-base58-encode',
                'inputs' => [['payload' => ['input' => 'publicSpendKey']]],
                'parameters' => [],
            ]],
            'outputs' => [['address' => ['step' => 'encode', 'output' => 'address']]],
        ], 0);
    });

    // 1.2 resolvePlan() rejects Monero 'keccak256' capability even on a valid contract (closed capabilities()).
    $expectRejected('B-F1', 'resolvePlan-rejects-keccak256-capability', 'unknown-capability', static function (): void {
        $flows = [
            'xmr-keccak' => [
                'id' => 'xmr-keccak',
                'contract' => 'hash160',
                'inputs' => ['bytes' => 'bytes'],
                'parameters' => [],
                'steps' => [[
                    'id' => 'k',
                    'kind' => 'capability',
                    'target' => 'keccak256',
                    'inputs' => [['port' => 'bytes', 'source' => ['input', 'bytes']]],
                    'parameters' => [],
                ]],
                'outputs' => [['port' => 'digest', 'source' => ['output', 'k', 'digest']]],
            ],
        ];
        resolvePlan($flows, 'xmr-keccak', [], 'xmr-mainnet');
    });

    // 1.3 resolvePlan() rejects Monero 'monero-base58-encode' capability even with custom $fixtureCatalogue.
    $expectRejected('B-F1', 'resolvePlan-rejects-monero-base58-encode-capability', 'unknown-capability', static function (): void {
        $customContracts = contracts();
        $customContracts['monero-standard'] = signature(['payload' => 'bytes'], [], ['address' => 'address']);
        $flows = [
            'xmr-enc' => [
                'id' => 'xmr-enc',
                'contract' => 'monero-standard',
                'inputs' => ['payload' => 'bytes'],
                'parameters' => [],
                'steps' => [[
                    'id' => 'enc',
                    'kind' => 'capability',
                    'target' => 'monero-base58-encode',
                    'inputs' => [['port' => 'payload', 'source' => ['input', 'payload']]],
                    'parameters' => [],
                ]],
                'outputs' => [['port' => 'address', 'source' => ['output', 'enc', 'address']]],
            ],
        ];
        resolvePlan($flows, 'xmr-enc', [], 'xmr-mainnet', $customContracts);
    });

    // 1.4 resolvePlan() rejects Taproot 'bech32m-v1-encode' capability.
    $expectRejected('B-F1', 'resolvePlan-rejects-bech32m-v1-encode-capability', 'unknown-capability', static function (): void {
        $flows = [
            'taproot-terminal' => [
                'id' => 'taproot-terminal',
                'contract' => 'key-hash-address',
                'inputs' => ['keyHash' => 'digest20'],
                'parameters' => ['network' => 'network'],
                'steps' => [[
                    'id' => 'enc',
                    'kind' => 'capability',
                    'target' => 'bech32m-v1-encode',
                    'inputs' => [['port' => 'program', 'source' => ['input', 'keyHash']]],
                    'parameters' => [['port' => 'hrp', 'source' => ['field', ['parameter', 'network'], 'segwitHrp']]],
                ]],
                'outputs' => [['port' => 'address', 'source' => ['output', 'enc', 'address']]],
            ],
        ];
        resolvePlan($flows, 'taproot-terminal', [], 'mainnet');
    });

    // 1.5 resolveSource() / resolvePlan() rejects @network.standardPrefix & @network.cashAddrPrefix (hardcoded 4-field gate).
    $expectRejected('B-F1', 'resolveSource-rejects-network-standardPrefix', 'unknown-field-projection', static function (): void {
        $earlier = [];
        resolveSource(
            ['field', ['parameter', 'network'], 'standardPrefix'],
            [],
            ['network' => ['parameter', 'network', 'xmr-mainnet']],
            $earlier,
            [],
        );
    });
    $expectRejected('B-F1', 'resolvePlan-rejects-network-cashAddrPrefix', 'unknown-field-projection', static function (): void {
        $flows = [
            'bch-proj' => [
                'id' => 'bch-proj',
                'contract' => 'key-hash-address',
                'inputs' => ['keyHash' => 'digest20'],
                'parameters' => ['network' => 'network'],
                'steps' => [[
                    'id' => 'enc',
                    'kind' => 'capability',
                    'target' => 'segwit-v0-keyhash-encode',
                    'inputs' => [['port' => 'program', 'source' => ['input', 'keyHash']]],
                    'parameters' => [['port' => 'hrp', 'source' => ['field', ['parameter', 'network'], 'cashAddrPrefix']]],
                ]],
                'outputs' => [['port' => 'address', 'source' => ['output', 'enc', 'address']]],
            ],
        ];
        resolvePlan($flows, 'bch-proj', [], 'bch-mainnet');
    });

    // =====================================================================
    // BREAK GROUP 2 (B-F2): ImmutableNetworkDefinition Bitcoin Lock-In
    // =====================================================================

    // 2.1 Monero network entries (standardPrefix/integratedPrefix/subaddressPrefix, no SLIP-132 publicVersions).
    $expectSemanticRejected('B-F2', 'ImmutableNetworkDefinition-rejects-monero-fields', 'definition-unknown-field', static function (): void {
        Network::fromEntries([
            ['identifier', 'xmr-mainnet'],
            ['standardPrefix', '12'],
            ['integratedPrefix', '13'],
            ['subaddressPrefix', '2a'],
        ]);
    });

    // 2.2 Adding Taproot 'p2tr' policy to Bitcoin ImmutableNetworkDefinition.
    $expectSemanticRejected('B-F2', 'ImmutableNetworkDefinition-rejects-taproot-p2tr-policy', 'definition-unknown-policy', static function (): void {
        Network::fromEntries([
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [
                ['0488b21e', 'p2pkh'],
                ['049d7cb2', 'p2sh-p2wpkh'],
                ['04b24746', 'p2wpkh'],
                ['0488b21f', 'p2tr'],
            ]],
        ]);
    });

    // 2.3 CashAddr 'cashAddrPrefix' field rejected by ImmutableNetworkDefinition.
    $expectSemanticRejected('B-F2', 'ImmutableNetworkDefinition-rejects-cashAddrPrefix', 'definition-unknown-field', static function (): void {
        Network::fromEntries([
            ['identifier', 'bch-mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['cashAddrPrefix', 'bitcoincash'],
            ['publicVersions', [['0488b21e', 'p2pkh']]],
        ]);
    });

    // =====================================================================
    // BREAK GROUP 3 (B-F3): C3 BoundedLineageChecker Silent Lineage Erasure
    // =====================================================================

    $moneroC3Catalogue = semanticCatalogue();
    $moneroC3Catalogue['contracts']['monero-subaddress'] = [
        'inputs' => [
            'privateViewKey' => 'monero-private-view-key',
            'publicSpendKey' => 'ed25519-point',
            'major' => 'uint32-index',
            'minor' => 'uint32-index',
        ],
        'parameters' => ['network' => 'network-context'],
        'outputs' => ['address' => 'monero-address-text'],
        'allowZeroStepExport' => false,
    ];
    $moneroC3Catalogue['projections']['network-context']['subaddressPrefix'] = 'monero-subaddress-prefix';
    $moneroC3Catalogue['capabilities']['monero-subaddr-scalar'] = [
        'inputs' => [
            'privateViewKey' => ['monero-private-view-key' => true],
            'major' => ['uint32-index' => true],
            'minor' => ['uint32-index' => true],
        ],
        'parameters' => [],
        'outputs' => ['scalar' => 'ed25519-scalar'],
    ];
    $moneroC3Catalogue['capabilities']['ed25519-add-scalar'] = [
        'inputs' => ['point' => ['ed25519-point' => true], 'scalar' => ['ed25519-scalar' => true]],
        'parameters' => [],
        'outputs' => ['derivedPoint' => 'ed25519-derived-spend-key'],
    ];
    $moneroC3Catalogue['capabilities']['ed25519-scalar-mult'] = [
        'inputs' => ['scalar' => ['monero-private-view-key' => true], 'point' => ['ed25519-derived-spend-key' => true]],
        'parameters' => [],
        'outputs' => ['derivedPoint' => 'ed25519-derived-view-key'],
    ];
    $moneroC3Catalogue['capabilities']['monero-subaddress-payload'] = [
        'inputs' => [
            'spendKey' => ['ed25519-derived-spend-key' => true],
            'viewKey' => ['ed25519-derived-view-key' => true],
        ],
        'parameters' => ['prefix' => ['monero-subaddress-prefix' => true]],
        'outputs' => ['payload' => 'monero-payload'],
    ];
    $moneroC3Catalogue['capabilities']['keccak256'] = [
        'inputs' => ['bytes' => ['monero-payload' => true]],
        'parameters' => [],
        'outputs' => ['digest' => 'keccak256-digest'],
    ];
    $moneroC3Catalogue['capabilities']['monero-base58-encode'] = [
        'inputs' => ['payload' => ['monero-payload' => true], 'checksum' => ['keccak256-digest' => true]],
        'parameters' => [],
        'outputs' => ['address' => 'monero-address-text'],
    ];

    // Valid diamond DAG: D feeds BOTH C = a*D AND payload(prefix, D, C) -> checksum = keccak256(payload) -> encode!
    $moneroSubPlan = [
        'nodes' => [
            new ProbeCapabilityNode(['scalar'], 'monero-subaddr-scalar', [
                'privateViewKey' => new ProbeRootInput('privateViewKey'),
                'major' => new ProbeRootInput('major'),
                'minor' => new ProbeRootInput('minor'),
            ], []),
            new ProbeCapabilityNode(['spend'], 'ed25519-add-scalar', [
                'point' => new ProbeRootInput('publicSpendKey'),
                'scalar' => new ProbeOutputOrigin(['scalar'], 'scalar'),
            ], []),
            new ProbeCapabilityNode(['view'], 'ed25519-scalar-mult', [
                'scalar' => new ProbeRootInput('privateViewKey'),
                'point' => new ProbeOutputOrigin(['spend'], 'derivedPoint'),
            ], []),
            new ProbeCapabilityNode(['payload'], 'monero-subaddress-payload', [
                'spendKey' => new ProbeOutputOrigin(['spend'], 'derivedPoint'),
                'viewKey' => new ProbeOutputOrigin(['view'], 'derivedPoint'),
            ], [
                'prefix' => new ProbeFieldProjection(new ProbeRootParameter('network', 'xmr-mainnet'), 'subaddressPrefix'),
            ]),
            new ProbeCapabilityNode(['checksum'], 'keccak256', [
                'bytes' => new ProbeOutputOrigin(['payload'], 'payload'),
            ], []),
            new ProbeCapabilityNode(['encode'], 'monero-base58-encode', [
                'payload' => new ProbeOutputOrigin(['payload'], 'payload'),
                'checksum' => new ProbeOutputOrigin(['checksum'], 'digest'),
            ], []),
        ],
        'outputs' => [
            'address' => new ProbeOutputOrigin(['encode'], 'address'),
        ],
    ];

    $moneroReport = BoundedLineageChecker::verify(
        $moneroSubPlan,
        'monero-subaddress',
        'subaddress',
        $moneroC3Catalogue,
    );
    $moneroExport = $moneroReport->exports['address'] ?? null;
    $confirmBreak(
        'B-F3',
        'BoundedLineageChecker-default-branch-silently-erases-all-lineage',
        $moneroExport instanceof SemanticFact
            && $moneroExport->type === 'monero-address-text'
            && $moneroExport->subjectType === null
            && $moneroExport->subjectOrigin === null
            && $moneroExport->networkOrigin === null
            && $moneroExport->requestOrigin === null
            && $moneroExport->terminalPolicy === null,
        'All 5 lineage fields (subjectType, subjectOrigin, networkOrigin, requestOrigin, terminalPolicy) dropped to null in deriveOutputs() default branch',
    );

    // Confirm SemanticFact structurally has only single nullable subjectOrigin (no fan-in set) and zero securityTier field.
    $refFact = new \ReflectionClass(SemanticFact::class);
    $factProps = array_map(static fn (\ReflectionProperty $p): string => $p->getName(), $refFact->getProperties());
    $confirmBreak(
        'B-F3',
        'SemanticFact-lacks-multi-parent-set-and-security-tier',
        in_array('subjectOrigin', $factProps, true)
            && !in_array('sourceOrigins', $factProps, true)
            && !in_array('securityTier', $factProps, true)
            && !in_array('sensitivity', $factProps, true),
        'SemanticFact properties=[' . implode(',', $factProps) . ']',
    );

    // =====================================================================
    // BREAK GROUP 4 (B-F4): C5/C6 Closed Dispatch, 33B/20B & uint31 Lock-In
    // =====================================================================

    $point32 = str_repeat("\x11", 32);

    // 4.1 ProviderWiring::admitPublicPoint rejects 32-byte Ed25519 / Taproot x-only point (strlen !== 33).
    $b41Ok = false;
    $b41Ev = '';
    try {
        $wiringM07->admitPublicPoint($point32);
    } catch (ProvisioningException $e) {
        $b41Ok = $e->reason === 'PROVIDER_FAILURE' && $e->detail === 'point-invalid-width';
        $b41Ev = "ProvisioningException(reason='{$e->reason}', detail='{$e->detail}')";
    }
    $confirmBreak('B-F4', 'ProviderWiring-admitPublicPoint-rejects-32B-point', $b41Ok, $b41Ev);

    // 4.2 C6PointAdditionOutcome::finite rejects 32-byte Ed25519 / Taproot x-only point.
    $expectC6('B-F4', 'C6PointAdditionOutcome-finite-rejects-32B-point', C6FailureReason::PROVIDER_FAILURE, static function () use ($point32): void {
        C6PointAdditionOutcome::finite($point32);
    });

    // 4.3 CapabilityOp::fromCapability rejects keccak256, ed25519-scalar-mult, bech32m-v1-encode, cashaddr-encode.
    foreach (['keccak256', 'ed25519-scalar-mult', 'bech32m-v1-encode', 'cashaddr-encode'] as $nonBtcCap) {
        $expectC6('B-F4', "CapabilityOp-rejects-$nonBtcCap", C6FailureReason::INTERNAL_FAILURE, static function () use ($nonBtcCap): void {
            CapabilityOp::fromCapability($nonBtcCap);
        });
    }

    // 4.4 validatePathCoordinate rejects valid Monero uint32 subaddress index 0x80000000 (2^31).
    $expectC6('B-F4', 'validatePathCoordinate-rejects-uint32-0x80000000', C6FailureReason::PATH_BOUNDS, static function (): void {
        validatePathCoordinate(0x80000000);
    });

    // 4.5 CAPABILITY_OWNERSHIP_METADATA is a closed 12-entry const missing 'keccak256' & CapabilityOp::outputPort() returns single string.
    $refOutPort = new \ReflectionMethod(CapabilityOp::class, 'outputPort');
    $outPortRet = $refOutPort->getReturnType();
    $confirmBreak(
        'B-F4',
        'CAPABILITY_OWNERSHIP_METADATA-closed-12-entries-single-output-port',
        count(CAPABILITY_OWNERSHIP_METADATA) === 12
            && !isset(CAPABILITY_OWNERSHIP_METADATA['keccak256'])
            && $outPortRet instanceof \ReflectionNamedType
            && $outPortRet->getName() === 'string',
        'CAPABILITY_OWNERSHIP_METADATA count=' . count(CAPABILITY_OWNERSHIP_METADATA) . ', outputPort() returns scalar string',
    );

    // =====================================================================
    // BREAK GROUP 5 (B-F5): Single-Contract Lock-In & CP-09 Watch-Only Blind Spot
    // =====================================================================

    // 5.1 BoundRoutePlan::buildVerifiedAssemblyData enforces single scalar $expectedBodyContract across all routes.
    $synthDefs = NetworkDefinitions::fromEntriesInternal([QualificationCatalogue::syntheticNetworkEntries()]);
    $heteroSource = [
        [
            'id' => 'flow-one',
            'contract' => 'make-result',
            'steps' => [[
                'id' => 'm',
                'capability' => 'make-result',
                'inputs' => [['address' => ['input' => 'address']]],
                'parameters' => [],
            ]],
            'outputs' => [['result' => ['step' => 'm', 'output' => 'result']]],
        ],
        [
            'id' => 'flow-two',
            'contract' => 'two-results',
            'steps' => [
                [
                    'id' => 'a',
                    'capability' => 'make-result',
                    'inputs' => [['address' => ['input' => 'address']]],
                    'parameters' => [],
                ],
                [
                    'id' => 'b',
                    'capability' => 'second-result-fixture',
                    'inputs' => [['address' => ['input' => 'address']]],
                    'parameters' => [],
                ],
            ],
            'outputs' => [
                ['first' => ['step' => 'a', 'output' => 'result']],
                ['second' => ['step' => 'b', 'output' => 'result']],
            ],
        ],
    ];
    $heteroRows = [
        ['network' => 'synthetic', 'policy' => 'route-one', 'set' => 'hetero', 'root' => 'flow-one', 'targets' => []],
        ['network' => 'synthetic', 'policy' => 'route-two', 'set' => 'hetero', 'root' => 'flow-two', 'targets' => []],
    ];
    $expectC6('B-F5', 'buildVerifiedAssemblyData-rejects-heterogeneous-contracts', C6FailureReason::INVALID_DEFINITION, static function () use ($heteroSource, $synthDefs, $heteroRows): void {
        BoundRoutePlan::buildVerifiedAssemblyData(
            $heteroSource,
            $synthDefs,
            $heteroRows,
            ['route-one' => true, 'route-two' => true],
            'make-result',
            false,
            false,
            '1A',
            null,
            null,
        );
    }, 'wrong-body');

    $expectC6('B-F5', 'buildVerifiedAssemblyData-rejects-array-of-expected-contracts', C6FailureReason::MALFORMED_INPUT, static function () use ($heteroSource, $synthDefs, $heteroRows): void {
        BoundRoutePlan::buildVerifiedAssemblyData(
            $heteroSource,
            $synthDefs,
            $heteroRows,
            ['route-one' => true, 'route-two' => true],
            ['make-result', 'two-results'],
            false,
            false,
            '1A',
            null,
            null,
        );
    });

    // 5.2 Crucial CP-09 counter-proof: root input literally named 'privateViewKey' flows through C2 + C3 + C6 with ZERO error!
    $cp09C2Contracts = contracts();
    $cp09C2Contracts['watch-only-leak'] = signature(['privateViewKey' => 'address'], [], ['result' => 'result']);
    $cp09Flow = [
        'id' => 'leak-private-view-key',
        'contract' => 'watch-only-leak',
        'inputs' => ['privateViewKey' => 'address'],
        'parameters' => [],
        'steps' => [[
            'id' => 'emit',
            'kind' => 'capability',
            'target' => 'make-result',
            'inputs' => [['port' => 'address', 'source' => ['input', 'privateViewKey']]],
            'parameters' => [],
        ]],
        'outputs' => [['port' => 'result', 'source' => ['output', 'emit', 'result']]],
    ];
    $cp09Plan = resolvePlan(
        ['leak-private-view-key' => $cp09Flow],
        'leak-private-view-key',
        [],
        'mainnet',
        $cp09C2Contracts,
        'cp09-blind-spot',
        ProbeOriginBuild::WithNodeRecords,
    );
    $cp09C3Catalogue = semanticCatalogue();
    $cp09C3Catalogue['contracts']['watch-only-leak'] = [
        'inputs' => ['privateViewKey' => 'fixture-address'],
        'parameters' => [],
        'outputs' => ['result' => 'fixture-result'],
        'allowZeroStepExport' => false,
    ];
    $cp09Report = BoundedLineageChecker::verify($cp09Plan, 'watch-only-leak', null, $cp09C3Catalogue);
    $secretViewKeySentinel = 'SENSITIVE_PRIVATE_VIEW_KEY_a_32B';
    $cp09ExecOut = DirectNodeFrameExecutor::executeRawPlan(
        $cp09Plan['nodes'],
        $cp09Plan['outputs'],
        false,
        ['privateViewKey' => $secretViewKeySentinel],
        [],
        $wiringM07,
        [],
        $mainnet,
        'p2pkh',
    );
    $confirmBreak(
        'B-F5',
        'CP09-privateViewKey-silently-passes-C2-C3-C6-and-leaks-to-output',
        $cp09Report->contract === 'watch-only-leak'
            && ($cp09ExecOut['result'] ?? null) === ('make-result(' . $secretViewKeySentinel . ')'),
        'C2 resolvePlan + C3 BoundedLineageChecker + C6 DirectNodeFrameExecutor emitted raw privateViewKey with ZERO security-tier error',
    );

    // =====================================================================
    // BREAK GROUP 6 (B-F6): Live Byte-Level Decomposition of M07 Setup Peak
    //                       & 8-Route Taproot-Scale Scaling Check
    // =====================================================================

    // Warmup once so static caches and autoload/opcodes are steady before measuring memory.
    $benchEnv = new LabEnvironmentCheck();
    $warmShipped = ShippedAssemblyV6::buildShipped(ProviderWiring::forM07($c6M07Entries(), $benchEnv));
    unset($warmShipped);

    // Monolithic 6-route ShippedAssemblyV6 reference measurement.
    memory_reset_peak_usage();
    $m6Base = memory_get_usage(false);
    $m6Asm = ShippedAssemblyV6::buildShipped(ProviderWiring::forM07($c6M07Entries(), $benchEnv));
    $sixRouteRetained = memory_get_usage(false) - $m6Base;
    $sixRoutePeak = memory_get_peak_usage(false) - $m6Base;
    unset($m6Asm);

    // Incremental stage-by-stage byte decomposition mirroring ShippedAssemblyV6::buildShipped().
    memory_reset_peak_usage();
    $decBase = memory_get_usage(false);
    $memBreakdown = [];
    $snap = static function (string $stage) use ($decBase, &$memBreakdown): void {
        $memBreakdown[$stage] = [
            'usage_B' => memory_get_usage(false) - $decBase,
            'peak_B' => memory_get_peak_usage(false) - $decBase,
        ];
    };

    $decWiring = ProviderWiring::forM07($c6M07Entries(), $benchEnv);
    $snap('0_provider_wiring');

    $revId = ShippedCatalogues::REVISION_M07_V1;
    $decSource = ShippedCatalogues::sourceForRevision($revId);
    $decDefs = NetworkDefinitions::shipped();
    $decRows = ShippedCatalogues::bindingRowsForRevision($revId);
    $snap('1_source_defs_binding_rows');

    $decLimits = AssemblyLimits::defaultLimits();
    $decFlows = [];
    foreach ($decSource as $i => $row) {
        $parsed = selectedFlow($row, $i);
        indexFlow($decFlows, $parsed);
    }
    $decDigest = exactCatalogueDigestFromIndexedFlows($decFlows);
    $snap('2_selectedFlow_indexFlow_digest');

    $decSelector = PairedCatalogueSelector::fromBindingRows($decDefs, $decRows, ShippedCatalogues::M07_POLICIES, true);
    $decSelections = $decSelector->allSelections();
    $snap('3_paired_selector_selections');

    $decStrictCat = c4RouteCatalogue(withSeparateDepth: false, requireAdmitNetwork: true);
    $snap('4_c4_route_catalogue_copy');

    $decVerifiedSubs = [];
    $decBoundPlans = [];
    $decRoutePlansFor5B = [];
    $decRouteCheckMeta = [];
    $decProvCache = [];
    $decTotalBudget = 0;
    $routeIdx = 0;

    foreach ($decSelections as $rKey => $sel) {
        ++$routeIdx;
        enforceExpansionLimits($decFlows, $sel->root, $sel->targets, $decLimits, $decTotalBudget);
        $resolvedPlan = resolvePlan($decFlows, $sel->root, $sel->targets, $sel->network->identifier, null, $sel->set, ProbeOriginBuild::WithNodeRecords);
        verifyReachedSubcompositionsForRoot($decFlows, $sel->root, $sel->targets, $sel->network->identifier, $sel->policy, $decStrictCat, $decVerifiedSubs);
        $finalPlan = bindAdmitNetworkParameter($resolvedPlan, null, projectRelativePath: true, bindAdmitNetwork: true);
        $report = BoundedLineageChecker::verify($finalPlan, $decFlows[$sel->root]['contract'], $sel->policy, $decStrictCat);
        $resultExport = $report->exports['result'] ?? null;
        $decRouteCheckMeta[$rKey] = [
            'contract' => $report->contract,
            'terminalPolicy' => $resultExport?->terminalPolicy,
            'networkContext' => $resultExport?->networkOrigin?->context,
        ];
        unset($resultExport, $report);
        $tDigest = canonicalTargetsDigest($sel->targets);
        $pKey = $sel->set . "\0" . $sel->root . "\0" . $tDigest;
        if (!isset($decProvCache[$pKey])) {
            $decProvCache[$pKey] = new PlanProvenance(
                $decDigest,
                $sel->set,
                $sel->root,
                $tDigest,
                collectOccurrenceCompositionMap($decFlows, $sel->root, $sel->targets),
                $revId,
            );
        }
        $decBoundPlans[$rKey] = $finalPlan;
        $decRoutePlansFor5B[$rKey] = ['plan' => $finalPlan];
        unset($resolvedPlan, $finalPlan);
        $snap("5_route_{$routeIdx}_{$rKey}");
    }

    unset($decFlows, $decVerifiedSubs, $decStrictCat, $decProvCache);
    $snap('6_after_loop_unset_before_5B');

    $publicDesc = $decSelector->toPublicEntryDescriptor();
    $verifiedEntry = verifyPublicEntryDescriptorForSelections($publicDesc, $decSelections, $decRoutePlansFor5B, $decRouteCheckMeta);
    unset($publicDesc, $verifiedEntry);
    $snap('7_after_5B_verify');

    unset($decRoutePlansFor5B, $decRouteCheckMeta, $decSelections, $decSource, $decRows);
    $snap('8_final_retained');
    unset($decWiring, $decDefs, $decSelector, $decBoundPlans);

    // 8-route Taproot-scale test (46 + 12 = 58 nodes across 8 routes via BoundRoutePlan::buildVerifiedAssemblyData):
    // mainnet (3) + testnet (3) + signet (p2wpkh: 6 nodes) + regtest (p2wpkh: 6 nodes) = exact 8 routes!
    $regtestEntries = [
        ['identifier', 'regtest'],
        ['p2pkhVersion', '6f'],
        ['p2shVersion', 'c4'],
        ['segwitHrp', 'bcrt'],
        ['publicVersions', [
            ['043587cf', 'p2pkh'],
            ['044a5262', 'p2sh-p2wpkh'],
            ['045f1cf6', 'p2wpkh'],
        ]],
    ];
    $buildEightRouteData = static function () use ($c6M07Entries, $benchEnv, $regtestEntries): array {
        $wiring = ProviderWiring::forM07($c6M07Entries(), $benchEnv);
        $defs = NetworkDefinitions::fromEntriesInternal([
            ShippedCatalogues::mainnetEntries(),
            ShippedCatalogues::testnetEntries(),
            QualificationCatalogue::signetEntries(),
            $regtestEntries,
        ]);
        $rows = ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M07_V1);
        $rows[] = [
            'network' => 'signet',
            'policy' => 'p2wpkh',
            'set' => 'bitcoin_m07_v1',
            'root' => 'public-address',
            'targets' => [['at' => ['encode'], 'composition' => 'native-witness-address']],
        ];
        $rows[] = [
            'network' => 'regtest',
            'policy' => 'p2wpkh',
            'set' => 'bitcoin_m07_v1',
            'root' => 'public-address',
            'targets' => [['at' => ['encode'], 'composition' => 'native-witness-address']],
        ];
        $source = ShippedCatalogues::sourceForRevision(ShippedCatalogues::REVISION_M07_V1);
        return [
            'wiring' => $wiring,
            'built' => BoundRoutePlan::buildVerifiedAssemblyData(
                $source,
                $defs,
                $rows,
                ShippedCatalogues::M07_POLICIES,
                'public-address',
                true,
                true,
                '1A',
                ShippedCatalogues::REVISION_M07_V1,
                null,
                true,
            ),
        ];
    };

    // Warmup 8-route build once
    $warm8 = $buildEightRouteData();
    unset($warm8);

    memory_reset_peak_usage();
    $m8Base = memory_get_usage(false);
    $built8Wrap = $buildEightRouteData();
    $eightRouteRetained = memory_get_usage(false) - $m8Base;
    $eightRoutePeak = memory_get_peak_usage(false) - $m8Base;
    $eightRouteNodeCount = 0;
    foreach ($built8Wrap['built']['boundPlans'] as $bp) {
        $eightRouteNodeCount += count($bp->nodes);
    }
    unset($built8Wrap);

    $confirmBreak(
        'B-F6',
        'M07-6-route-peak-measured-and-8-route-scaling-grows-above-6-route',
        $sixRoutePeak > 0 && $eightRoutePeak > $sixRoutePeak && $eightRouteNodeCount === 58,
        "6-route peak={$sixRoutePeak} B, 8-route peak={$eightRoutePeak} B (delta=" . ($eightRoutePeak - $sixRoutePeak) . " B, crosses_128KiB=" . ($eightRoutePeak > 131072 ? 'true' : 'false') . ')',
    );

    // =====================================================================
    // BREAK GROUP 7 (B-F7): Live PHP @internal Bypass from ExternalConsumerAttack
    // =====================================================================

    $bypassResults = InternalBypassProver::executeAllBypasses($wiringM07, $mainnet);
    foreach ($bypassResults as $surface => $succeeded) {
        $confirmBreak(
            'B-F7',
            "ExternalConsumerAttack-bypassed-$surface",
            $succeeded === true,
            "Namespace ExternalConsumerAttack directly called @internal/control surface '$surface' with zero PHP visibility error",
        );
    }

    echo json_encode([
        'php' => PHP_VERSION,
        'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
        'zend_exception_ignore_args' => (bool) ini_get('zend.exception_ignore_args'),
        'probe' => 'm05-fitness-breaks-counter-proof',
        'checks_passed' => $checksPassed,
        'counts_by_group' => $countsByGroup,
        'breaks_confirmed' => $breaksConfirmed,
        'memory_breakdown_B' => [
            'six_route_shipped_peak_B' => $sixRoutePeak,
            'six_route_shipped_retained_B' => $sixRouteRetained,
            'six_route_headroom_to_128KiB_B' => 131072 - $sixRoutePeak,
            'stages' => $memBreakdown,
        ],
        'eight_route_peak_B' => $eightRoutePeak,
        'eight_route_retained_B' => $eightRouteRetained,
        'eight_route_nodes' => $eightRouteNodeCount,
        'eight_route_crosses_128KiB' => $eightRoutePeak > 131072,
    ], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
}
