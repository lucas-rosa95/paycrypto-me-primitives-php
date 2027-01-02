<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Public;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Bitcoin\Address\PublicAddressResult;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;
use PayCryptoMe\Primitives\Inspection\AssemblyInspectionView;
use PayCryptoMe\Primitives\Inspection\PortOrigin;
use PayCryptoMe\Primitives\Inspection\PortOriginKind;
use PayCryptoMe\Primitives\Inspection\RouteInspectionView;
use PayCryptoMe\Primitives\Inspection\SecurityTier;
use PayCryptoMe\Primitives\Inspection\StepInspectionView;
use PayCryptoMe\Primitives\Inspection\StepOwnership;
use PayCryptoMe\Primitives\Provider\Base58Check;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;
use PayCryptoMe\Primitives\Provider\HmacSha512;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\Ripemd160;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;
use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;
use PayCryptoMe\Primitives\Provider\Sha256;
use PayCryptoMe\Primitives\Tests\Support\SecretLabelSha256;
use PayCryptoMe\Primitives\Tests\Support\SpyBase58Check;
use PayCryptoMe\Primitives\Tests\Support\SpyProviders;
use PayCryptoMe\Primitives\Tests\Support\SpySegwitV0Encoder;
use PayCryptoMe\Primitives\Tests\Support\SpySha256;
use PayCryptoMe\Primitives\Tests\Support\UninitializedLabelSha256;
use PHPUnit\Framework\TestCase;

final class InspectionSecurityAndContractParityTest extends TestCase
{
    private const string PINNED_M06_CATALOGUE_DIGEST = 'b1f62f4f794aca0c82b85006ab90c58b2455e53dde3bfbf60348fcd07d2b9fa4';
    private const string SLIP0132_XPUB = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';

    public function testReflectionParityAgainstPublicApiFreeze(): void
    {
        $expectedReasons = [
            'MALFORMED_INPUT' => 'malformed_input',
            'UNSUPPORTED_INTENT' => 'unsupported_intent',
            'UNSUPPORTED_VERSION' => 'unsupported_version',
            'INCOMPATIBLE_INTENT' => 'incompatible_intent',
            'PATH_BOUNDS' => 'path_bounds',
            'INVALID_CHILD' => 'invalid_child',
            'INVALID_DEFINITION' => 'invalid_definition',
            'ENVIRONMENT_FAILURE' => 'environment_failure',
            'PROVIDER_FAILURE' => 'provider_failure',
            'INTERNAL_FAILURE' => 'internal_failure',
        ];
        $actualReasons = [];
        foreach (FailureReason::cases() as $case) {
            $actualReasons[$case->name] = $case->value;
        }
        self::assertSame($expectedReasons, $actualReasons);

        $expectedPolicies = ['P2PKH' => 'p2pkh', 'P2SH_P2WPKH' => 'p2sh-p2wpkh', 'P2WPKH' => 'p2wpkh'];
        $actualPolicies = [];
        foreach (AddressPolicy::cases() as $case) {
            $actualPolicies[$case->name] = $case->value;
        }
        self::assertSame($expectedPolicies, $actualPolicies);

        $expectedNetworks = ['MAINNET' => 'mainnet', 'TESTNET' => 'testnet'];
        $actualNetworks = [];
        foreach (BitcoinNetwork::cases() as $case) {
            $actualNetworks[$case->name] = $case->value;
        }
        self::assertSame($expectedNetworks, $actualNetworks);

        $expectedOriginKinds = [
            'INPUT' => 'input',
            'PARAMETER' => 'parameter',
            'STEP_OUTPUT' => 'output',
            'FIELD_PROJECTION' => 'field',
        ];
        $actualOriginKinds = [];
        foreach (PortOriginKind::cases() as $case) {
            $actualOriginKinds[$case->name] = $case->value;
        }
        self::assertSame($expectedOriginKinds, $actualOriginKinds);

        $expectedSecurityTiers = ['PUBLIC_ONLY' => 'PUBLIC_ONLY'];
        $actualSecurityTiers = [];
        foreach (SecurityTier::cases() as $case) {
            $actualSecurityTiers[$case->name] = $case->value;
        }
        self::assertSame($expectedSecurityTiers, $actualSecurityTiers);

        $expectedOwnerships = ['OWNED' => 'owned', 'DELEGATED' => 'delegated'];
        $actualOwnerships = [];
        foreach (StepOwnership::cases() as $case) {
            $actualOwnerships[$case->name] = $case->value;
        }
        self::assertSame($expectedOwnerships, $actualOwnerships);

        $networks = NetworkDefinitions::shipped();
        self::assertSame(['mainnet', 'testnet'], $networks->identifiers());
        $mainnet = $networks->get(BitcoinNetwork::MAINNET);
        $testnet = $networks->get(BitcoinNetwork::TESTNET);
        self::assertSame($mainnet, $networks->get('mainnet'));
        self::assertSame($testnet, $networks->get('testnet'));
        self::assertSame('00', $mainnet->p2pkhVersionHex);
        self::assertSame('05', $mainnet->p2shVersionHex);
        self::assertSame('bc', $mainnet->segwitHrp);
        self::assertSame('6f', $testnet->p2pkhVersionHex);
        self::assertSame('c4', $testnet->p2shVersionHex);
        self::assertSame('tb', $testnet->segwitHrp);

        $assembly = DerivePublicAddress::default()->inspect();
        self::assertSame('bitcoin', $assembly->protocolId);
        self::assertSame('bitcoin-m06-p2pkh-v1', $assembly->revisionId);
        self::assertSame(SecurityTier::PUBLIC_ONLY, $assembly->maxSecurityTier);
        self::assertSame(self::PINNED_M06_CATALOGUE_DIGEST, $assembly->catalogueDigest);
        self::assertSame('raw-public-request-admission', $assembly->preludeCapability);
        self::assertSame(['mainnet/p2pkh', 'testnet/p2pkh'], $assembly->supportedRoutes);
        self::assertCount(5, $assembly->providerBindings);
        self::assertSame(
            ['base58check', 'hmac-sha512', 'ripemd160', 'secp256k1-point-ops', 'sha256'],
            array_keys($assembly->providerBindings),
        );

        foreach ([
            DerivePublicAddress::class,
            NetworkDefinition::class,
            NetworkDefinitions::class,
            PublicAddressResult::class,
            PrimitivesException::class,
            SetupDiagnostic::class,
            PortOrigin::class,
            AssemblyInspectionView::class,
            RouteInspectionView::class,
            StepInspectionView::class,
            BitcoinProviders::class,
            PointAdditionOutcome::class,
        ] as $cls) {
            $rc = new \ReflectionClass($cls);
            self::assertTrue($rc->isFinal(), $cls);
            self::assertFalse($rc->implementsInterface(\Serializable::class), $cls);
            self::assertFalse($rc->hasMethod('serialize'), $cls);
            self::assertFalse($rc->hasMethod('unserialize'), $cls);
        }
    }

    public function testExactPublicMethodSetsAcrossAll24Symbols(): void
    {
        /** @var array<class-string, list<string>> $expectedMethods */
        $expectedMethods = [
            FailureReason::class => ['cases', 'from', 'tryFrom'],
            PrimitivesException::class => ['__construct', '__serialize', '__unserialize'],
            SetupDiagnostic::class => ['__serialize', '__unserialize', 'create'],
            AssemblyInspectionView::class => ['__construct', '__serialize', '__unserialize'],
            RouteInspectionView::class => ['__construct', '__serialize', '__unserialize'],
            StepInspectionView::class => ['__construct', '__serialize', '__unserialize'],
            PortOrigin::class => ['__serialize', '__unserialize', 'fieldProjection', 'input', 'parameter', 'stepOutput'],
            Base58Check::class => ['decode', 'encode'],
            BitcoinProviders::class => [
                '__serialize',
                '__unserialize',
                'base58Check',
                'default',
                'explicit',
                'hmacSha512',
                'ripemd160',
                'secp256k1',
                'segwitV0KeyHashEncoder',
                'sha256',
                'withBase58Check',
                'withHmacSha512',
                'withRipemd160',
                'withSecp256k1',
                'withSegwitV0KeyHashEncoder',
                'withSha256',
            ],
            HmacSha512::class => ['mac'],
            PointAdditionOutcome::class => [
                '__serialize',
                '__unserialize',
                'compressedPublicKey',
                'finite',
                'infinity',
                'isInfinity',
            ],
            Ripemd160::class => ['hash'],
            Secp256k1PointOperations::class => ['addScalar', 'admit'],
            SegwitV0KeyHashEncoder::class => ['encode'],
            Sha256::class => ['hash'],
            AddressPolicy::class => ['cases', 'from', 'tryFrom'],
            BitcoinNetwork::class => ['cases', 'from', 'tryFrom'],
            DerivePublicAddress::class => [
                '__serialize',
                '__unserialize',
                'default',
                'derive',
                'inspect',
                'inspectRoute',
                'withProviders',
            ],
            NetworkDefinition::class => [
                '__serialize',
                '__unserialize',
                'define',
                'p2pkhVersionBytes',
                'p2shVersionBytes',
                'policyForPublicVersionBytes',
                'publicVersionBytesForPolicy',
                'publicVersionsHex',
                'semanticallyEquals',
            ],
            NetworkDefinitions::class => [
                '__serialize',
                '__unserialize',
                'get',
                'identifiers',
                'resolveEquivalent',
                'shipped',
            ],
            PublicAddressResult::class => ['__construct', '__serialize', '__unserialize'],
            PortOriginKind::class => ['cases', 'from', 'tryFrom'],
            SecurityTier::class => ['cases', 'from', 'tryFrom'],
            StepOwnership::class => ['cases', 'from', 'tryFrom'],
        ];

        self::assertCount(24, $expectedMethods);

        foreach ($expectedMethods as $cls => $expected) {
            $rc = new \ReflectionClass($cls);
            $actualOwn = [];
            foreach ($rc->getMethods(\ReflectionMethod::IS_PUBLIC) as $method) {
                if ($method->getDeclaringClass()->getName() === $cls) {
                    $actualOwn[] = $method->getName();
                }
            }
            sort($actualOwn, SORT_STRING);
            sort($expected, SORT_STRING);
            self::assertSame($expected, $actualOwn, "Public method mismatch on {$cls}");

            if ($cls !== PrimitivesException::class) {
                $actualAll = array_map(
                    static fn(\ReflectionMethod $m): string => $m->getName(),
                    $rc->getMethods(\ReflectionMethod::IS_PUBLIC),
                );
                sort($actualAll, SORT_STRING);
                self::assertSame($expected, $actualAll, "Inherited/all public method mismatch on {$cls}");
            }
        }
    }

    public function testInspectionViewsRejectInvalidOriginMapsAndComputeStepCount(): void
    {
        $validOrigin = PortOrigin::input('request');
        $validStep = new StepInspectionView(
            index: 0,
            occurrencePath: ['stepA'],
            capability: 'cap-a',
            ownership: StepOwnership::OWNED,
            securityTier: SecurityTier::PUBLIC_ONLY,
            providerContracts: ['sha256'],
            providerLabels: ['sha256' => 'php-runtime-sha256'],
            inputs: ['port' => $validOrigin],
            parameters: ['param' => PortOrigin::parameter('network')],
            outputs: ['out'],
        );

        $validRoute = new RouteInspectionView(
            routeKey: 'mainnet/p2pkh',
            networkId: 'mainnet',
            policy: 'p2pkh',
            bodyContract: 'public-address',
            rootFlow: 'public-address',
            steps: [$validStep],
            outputs: ['out' => PortOrigin::stepOutput(['stepA'], 'out')],
        );
        self::assertSame(1, $validRoute->stepCount);
        self::assertInstanceOf(PortOrigin::class, $validRoute->outputs['out']);

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new StepInspectionView(
                0,
                ['stepA'],
                'cap-a',
                StepOwnership::OWNED,
                SecurityTier::PUBLIC_ONLY,
                ['sha256'],
                ['sha256' => 'php-runtime-sha256'],
                ['port' => [0 => 'val']],
                [],
                ['out'],
            ),
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new StepInspectionView(
                0,
                ['stepA'],
                'cap-a',
                StepOwnership::OWNED,
                SecurityTier::PUBLIC_ONLY,
                ['sha256'],
                ['sha256' => 'php-runtime-sha256'],
                [0 => $validOrigin],
                [],
                ['out'],
            ),
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new StepInspectionView(
                0,
                ['stepA'],
                'cap-a',
                StepOwnership::OWNED,
                SecurityTier::PUBLIC_ONLY,
                ['sha256'],
                ['sha256' => 'php-runtime-sha256'],
                ['port' => $validOrigin],
                ['' => PortOrigin::parameter('network')],
                ['out'],
            ),
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new StepInspectionView(
                0,
                ['stepA'],
                'cap-a',
                StepOwnership::OWNED,
                SecurityTier::PUBLIC_ONLY,
                ['sha256'],
                ['sha256' => 'php-runtime-sha256'],
                ['port' => ['nested' => ['bad' => new \stdClass()]]],
                [],
                ['out'],
            ),
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new RouteInspectionView(
                'mainnet/p2pkh',
                'mainnet',
                'p2pkh',
                'public-address',
                'public-address',
                [$validStep],
                ['out' => [0 => 'val']],
            ),
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new RouteInspectionView(
                'mainnet/p2pkh',
                'mainnet',
                'p2pkh',
                'public-address',
                'public-address',
                [$validStep],
                ['out' => ['nested' => 1.5]],
            ),
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new RouteInspectionView(
                'mainnet/p2pkh',
                'mainnet',
                'p2pkh',
                'public-address',
                'public-address',
                [$validStep],
                ['' => PortOrigin::stepOutput(['stepA'], 'out')],
            ),
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new RouteInspectionView(
                'mainnet/p2pkh',
                'mainnet',
                'p2pkh',
                'public-address',
                'public-address',
                [new StepInspectionView(
                    1,
                    ['stepA'],
                    'cap-a',
                    StepOwnership::OWNED,
                    SecurityTier::PUBLIC_ONLY,
                    [],
                    [],
                    [],
                    [],
                    ['out'],
                )],
                ['out' => PortOrigin::stepOutput(['stepA'], 'out')],
            ),
        );
    }

    public function testInspectRouteParityWithDeriveStagesAndDetachedMutationSafety(): void
    {
        $service = DerivePublicAddress::default();
        $assembly = $service->inspect();
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get(BitcoinNetwork::MAINNET);
        $testnet = $networks->get(BitcoinNetwork::TESTNET);

        $equivalentMainnet = NetworkDefinition::define(
            identifier: 'mainnet',
            p2pkhVersionHex: '00',
            p2shVersionHex: '05',
            segwitHrp: 'bc',
            p2pkhPublicVersionHex: '0488b21e',
            p2shP2wpkhPublicVersionHex: '049d7cb2',
            p2wpkhPublicVersionHex: '04b24746',
        );

        $mainnetRoute = $service->inspectRoute($mainnet, AddressPolicy::P2PKH);
        $equivalentRoute = $service->inspectRoute($equivalentMainnet, AddressPolicy::P2PKH);
        $testnetRoute = $service->inspectRoute($testnet, AddressPolicy::P2PKH);

        self::assertEquals($assembly->routes['mainnet/p2pkh'], $mainnetRoute);
        self::assertEquals($mainnetRoute, $equivalentRoute);
        self::assertEquals($assembly->routes['testnet/p2pkh'], $testnetRoute);
        self::assertSame(7, $mainnetRoute->stepCount);
        self::assertSame(StepOwnership::OWNED, $mainnetRoute->steps[0]->ownership);
        self::assertSame(StepOwnership::DELEGATED, $mainnetRoute->steps[2]->ownership);
        self::assertSame(SecurityTier::PUBLIC_ONLY, $mainnetRoute->steps[0]->securityTier);
        self::assertEquals(PortOrigin::stepOutput(['result'], 'result'), $mainnetRoute->outputs['result']);
        self::assertEquals(PortOrigin::input('request'), $mainnetRoute->steps[0]->inputs['request']);
        self::assertEquals(PortOrigin::parameter('network'), $mainnetRoute->steps[0]->parameters['network']);
        self::assertEquals(
            PortOrigin::fieldProjection(PortOrigin::input('request'), 'relativePath'),
            $mainnetRoute->steps[1]->inputs['path'],
        );
        self::assertEquals(
            PortOrigin::fieldProjection(PortOrigin::stepOutput(['derive'], 'node'), 'publicKey'),
            $mainnetRoute->steps[2]->inputs['bytes'],
        );
        foreach ($mainnetRoute->outputs as $origin) {
            self::assertInstanceOf(PortOrigin::class, $origin);
        }
        foreach ($mainnetRoute->steps as $step) {
            foreach ([$step->inputs, $step->parameters] as $map) {
                foreach ($map as $origin) {
                    self::assertInstanceOf(PortOrigin::class, $origin);
                }
            }
        }

        // Stage 1: unknown network -> UNSUPPORTED_INTENT, conflicting network -> INVALID_DEFINITION.
        $signet = NetworkDefinition::define(
            identifier: 'signet',
            p2pkhVersionHex: '6f',
            p2shVersionHex: 'c4',
            segwitHrp: 'tb',
            p2pkhPublicVersionHex: '043587cf',
            p2shP2wpkhPublicVersionHex: '044a5262',
            p2wpkhPublicVersionHex: '045f1cf6',
        );
        $conflictingMainnet = NetworkDefinition::define(
            identifier: 'mainnet',
            p2pkhVersionHex: '01',
            p2shVersionHex: '05',
            segwitHrp: 'bc',
            p2pkhPublicVersionHex: '0488b21e',
            p2shP2wpkhPublicVersionHex: '049d7cb2',
            p2wpkhPublicVersionHex: '04b24746',
        );

        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->inspectRoute($signet, AddressPolicy::P2PKH));
        $this->assertThrowsReason(FailureReason::INVALID_DEFINITION, static fn() => $service->inspectRoute($conflictingMainnet, AddressPolicy::P2PKH));

        // Stage 3 & 4b parity plus native TypeError for non-enum policy.
        $invokeUntyped = static fn(\Closure $fn, mixed ...$args): mixed => $fn(...$args);
        foreach (['', 123, null] as $badPolicy) {
            try {
                $invokeUntyped($service->inspectRoute(...), $mainnet, $badPolicy);
                self::fail('Expected \TypeError for non-enum policy.');
            } catch (\TypeError $e) {
                self::assertStringContainsString('$policy', $e->getMessage());
            }
        }
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->inspectRoute($mainnet, AddressPolicy::P2SH_P2WPKH));
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->inspectRoute($testnet, AddressPolicy::P2WPKH));
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->inspectRoute($testnet, AddressPolicy::P2SH_P2WPKH));

        // Detached mutation safety on DTO arrays and PublicAddressResult.
        $supportedCopy = $assembly->supportedRoutes;
        $supportedCopy[] = 'mainnet/p2wpkh';
        self::assertSame(['mainnet/p2pkh', 'testnet/p2pkh'], $assembly->supportedRoutes);

        $outputsCopy = $mainnetRoute->outputs;
        $outputsCopy['injected'] = PortOrigin::input('injected');
        self::assertArrayNotHasKey('injected', $mainnetRoute->outputs);

        $step0 = $mainnetRoute->steps[0];
        $inputsCopy = $step0->inputs;
        $inputsCopy['injected'] = PortOrigin::input('injected');
        self::assertArrayNotHasKey('injected', $step0->inputs);

        $coord = 5;
        $aliasedPath = [&$coord, 6];
        $result = new PublicAddressResult('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', 'mainnet', AddressPolicy::P2PKH, $aliasedPath);
        $coord = 99;
        self::assertSame([5, 6], $result->relativePath);
    }

    public function testRecursiveSensitiveParameterTraceCanaryZeroLeaks(): void
    {
        self::assertSame('0', ini_get('zend.exception_ignore_args'));

        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get(BitcoinNetwork::MAINNET);

        $canaryKey = 'CANARY_XPUB_SECRET_9911';
        $canaryPath = 'CANARY_PATH_SECRET_8822';
        $canaryDiag = 'CANARY DIAG SECRET! 7733';
        $canaryVendor = 'CANARY_VENDOR_SECRET_6644';

        // 1. Canary inside $extendedPublicKey (shape rejection + Base58 decode rejection).
        try {
            $service->derive($canaryKey . ' bad', [0], $mainnet, AddressPolicy::P2PKH);
            self::fail('Expected MALFORMED_INPUT');
        } catch (\Throwable $e) {
            $this->assertNoCanaryLeak($e, $canaryKey);
        }

        try {
            $service->derive($canaryKey, [0], $mainnet, AddressPolicy::P2PKH);
            self::fail('Expected MALFORMED_INPUT');
        } catch (\Throwable $e) {
            $this->assertNoCanaryLeak($e, $canaryKey);
        }

        // 2. Canary inside $relativePath (non-array type rejection + bad coordinate).
        $invokeDerive = static function (
            \Closure $fn,
            #[\SensitiveParameter]
            mixed $xpub,
            #[\SensitiveParameter]
            mixed $path,
            mixed $network,
            mixed $policy,
        ): mixed {
            return $fn($xpub, $path, $network, $policy);
        };
        try {
            $invokeDerive($service->derive(...), self::SLIP0132_XPUB, $canaryPath, $mainnet, AddressPolicy::P2PKH);
            self::fail('Expected \TypeError');
        } catch (\TypeError $e) {
            $this->assertNoCanaryLeak($e, $canaryPath);
        }

        try {
            $invokeDerive($service->derive(...), self::SLIP0132_XPUB, [$canaryPath], $mainnet, AddressPolicy::P2PKH);
            self::fail('Expected PATH_BOUNDS');
        } catch (\Throwable $e) {
            $this->assertNoCanaryLeak($e, $canaryPath);
        }

        // 3. \TypeError on arg #3 $network redacts args #1 and #2.
        try {
            $invokeDerive($service->derive(...), $canaryKey, [$canaryPath], 'not-a-network', AddressPolicy::P2PKH);
            self::fail('Expected \TypeError');
        } catch (\TypeError $e) {
            $this->assertNoCanaryLeak($e, $canaryKey);
            $this->assertNoCanaryLeak($e, $canaryPath);
        }

        // 4. SetupDiagnostic::create() sanitizes canaries out of every field.
        $diag = SetupDiagnostic::create(
            code: $canaryDiag,
            field: $canaryDiag,
            entryIndex: SetupDiagnostic::MAX_ORDINAL + 1,
            duplicateEntryIndex: 0,
        );
        self::assertSame('invalid-definition', $diag->code);
        self::assertNull($diag->field);
        self::assertNull($diag->entryIndex);
        self::assertNull($diag->duplicateEntryIndex);

        // 5. Provider throwing paths redact input canaries and strip vendor exception messages.
        $validXpub = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
        $shaCalled = false;
        $throwingSha = new SpySha256(static function () use ($canaryVendor, &$shaCalled): never {
            $shaCalled = true;

            throw new \RuntimeException("internal secret {$canaryVendor}");
        });
        $base58Called = false;
        $throwingBase58 = new SpyBase58Check(decodeHandler: static function () use ($canaryVendor, &$base58Called): never {
            $base58Called = true;

            throw new \RuntimeException("decode secret {$canaryVendor}");
        });

        foreach ([
            BitcoinProviders::default()->withSha256($throwingSha),
            BitcoinProviders::default()->withBase58Check($throwingBase58),
        ] as $providers) {
            $throwingService = DerivePublicAddress::withProviders($providers);
            try {
                $throwingService->derive($validXpub, [0], $mainnet, AddressPolicy::P2PKH);
                self::fail('Expected failure');
            } catch (PrimitivesException $e) {
                self::assertSame(FailureReason::PROVIDER_FAILURE, $e->reason);
                $this->assertNoCanaryLeak($e, $validXpub);
                $this->assertNoCanaryLeak($e, $canaryVendor);
            }
        }
        self::assertTrue($shaCalled, 'Throwing SHA-256 spy must execute on valid xpub/path.');
        self::assertTrue($base58Called, 'Throwing Base58Check spy must execute on valid xpub/path.');
    }

    public function testColdSetupMemoryBudgetUnder128KiB(): void
    {
        $doubles = SpyProviders::lightweightDoubles();

        // Warm autoloading once.
        $warm = DerivePublicAddress::withProviders($doubles);
        self::assertSame('bitcoin-m06-p2pkh-v1', $warm->inspect()->revisionId);
        unset($warm);
        gc_collect_cycles();

        $budgetBytes = 131072;
        $negativeRetained = 0;
        $retainedCrossings = 0;
        $peakCrossings = 0;
        $maxRetained = 0;
        $maxPeak = 0;

        for ($sample = 0; $sample < 20; ++$sample) {
            gc_collect_cycles();
            $before = memory_get_usage(false);
            memory_reset_peak_usage();
            $fresh = DerivePublicAddress::withProviders($doubles);
            $after = memory_get_usage(false);
            $peak = memory_get_peak_usage(false);
            unset($fresh);

            $retained = $after - $before;
            $peakDelta = $peak - $before;

            if ($retained < 0) {
                ++$negativeRetained;
            }
            if ($retained >= $budgetBytes) {
                ++$retainedCrossings;
            }
            if ($peakDelta >= $budgetBytes) {
                ++$peakCrossings;
            }
            if ($retained > $maxRetained) {
                $maxRetained = $retained;
            }
            if ($peakDelta > $maxPeak) {
                $maxPeak = $peakDelta;
            }
        }

        self::assertSame(0, $negativeRetained, 'Cold setup retained memory delta must be non-negative.');
        self::assertSame(0, $retainedCrossings, "Cold setup max retained {$maxRetained} bytes exceeded 128 KiB budget.");
        self::assertSame(0, $peakCrossings, "Cold setup max peak {$maxPeak} bytes exceeded 128 KiB budget.");
    }

    public function testNetworkDefinitionAndCatalogCoverageBoundaries(): void
    {
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get(BitcoinNetwork::MAINNET);
        $testnet = $networks->get(BitcoinNetwork::TESTNET);

        self::assertSame("\x00", $mainnet->p2pkhVersionBytes());
        self::assertSame("\x05", $mainnet->p2shVersionBytes());
        self::assertSame("\x6f", $testnet->p2pkhVersionBytes());
        self::assertSame("\xc4", $testnet->p2shVersionBytes());

        self::assertSame("\x04\x88\xb2\x1e", $mainnet->publicVersionBytesForPolicy(AddressPolicy::P2PKH));
        self::assertSame("\x04\x9d\x7c\xb2", $mainnet->publicVersionBytesForPolicy(AddressPolicy::P2SH_P2WPKH));
        self::assertSame("\x04\xb2\x47\x46", $mainnet->publicVersionBytesForPolicy(AddressPolicy::P2WPKH));

        $invokeUntyped = static fn(\Closure $fn, mixed ...$args): mixed => $fn(...$args);
        foreach (['unmapped-policy', '', 123, null] as $badPolicy) {
            try {
                $invokeUntyped($mainnet->publicVersionBytesForPolicy(...), $badPolicy);
                self::fail('Expected \TypeError for non-enum policy.');
            } catch (\TypeError $e) {
                self::assertStringContainsString('$policy', $e->getMessage());
            }
        }

        self::assertSame(AddressPolicy::P2PKH, $mainnet->policyForPublicVersionBytes("\x04\x88\xb2\x1e"));
        self::assertSame(AddressPolicy::P2SH_P2WPKH, $mainnet->policyForPublicVersionBytes("\x04\x9d\x7c\xb2"));
        self::assertSame(AddressPolicy::P2WPKH, $mainnet->policyForPublicVersionBytes("\x04\xb2\x47\x46"));
        self::assertNull($mainnet->policyForPublicVersionBytes("\xde\xad\xbe\xef"));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $mainnet->policyForPublicVersionBytes("\x04\x88\xb2"));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $mainnet->policyForPublicVersionBytes("\x04\x88\xb2\x1e\x00"));

        // Numeric-ASCII 4-byte binary version keys ('31323334' = "1234", '2d313233' = "-123") must never suffer PHP int-key coercion.
        $numericVersionNet = NetworkDefinition::define(
            identifier: 'numeric-ver-net',
            p2pkhVersionHex: '00',
            p2shVersionHex: '05',
            segwitHrp: 'nv',
            p2pkhPublicVersionHex: '31323334',
            p2shP2wpkhPublicVersionHex: '2d313233',
            p2wpkhPublicVersionHex: '30303030',
        );
        self::assertSame(AddressPolicy::P2PKH, $numericVersionNet->policyForPublicVersionBytes('1234'));
        self::assertSame(AddressPolicy::P2SH_P2WPKH, $numericVersionNet->policyForPublicVersionBytes('-123'));
        self::assertSame(AddressPolicy::P2WPKH, $numericVersionNet->policyForPublicVersionBytes('0000'));
        self::assertSame('1234', $numericVersionNet->publicVersionBytesForPolicy(AddressPolicy::P2PKH));
        self::assertSame('-123', $numericVersionNet->publicVersionBytesForPolicy(AddressPolicy::P2SH_P2WPKH));
        self::assertSame('0000', $numericVersionNet->publicVersionBytesForPolicy(AddressPolicy::P2WPKH));
        self::assertNull($numericVersionNet->policyForPublicVersionBytes('9999'));

        // Narrowed setup diagnostics for define() field validation and duplicate mapping detection.
        try {
            NetworkDefinition::define(
                identifier: '',
                p2pkhVersionHex: '00',
                p2shVersionHex: '05',
                segwitHrp: 'bc',
                p2pkhPublicVersionHex: '0488b21e',
                p2shP2wpkhPublicVersionHex: '049d7cb2',
                p2wpkhPublicVersionHex: '04b24746',
            );
            self::fail('Expected invalid-network-identifier INVALID_DEFINITION.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            self::assertNotNull($e->setupDiagnostic);
            self::assertSame('invalid-network-identifier', $e->setupDiagnostic->code);
            self::assertSame('identifier', $e->setupDiagnostic->field);
            self::assertNull($e->setupDiagnostic->entryIndex);
            self::assertNull($e->setupDiagnostic->duplicateEntryIndex);
        }

        try {
            NetworkDefinition::define(
                identifier: 'bad-ver',
                p2pkhVersionHex: '00',
                p2shVersionHex: '05',
                segwitHrp: 'bc',
                p2pkhPublicVersionHex: '0488b21e',
                p2shP2wpkhPublicVersionHex: '049d7cb2',
                p2wpkhPublicVersionHex: 'zzzzzzzz',
            );
            self::fail('Expected invalid-public-version-entry INVALID_DEFINITION.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            self::assertNotNull($e->setupDiagnostic);
            self::assertSame('invalid-public-version-entry', $e->setupDiagnostic->code);
            self::assertSame('p2wpkhPublicVersionHex', $e->setupDiagnostic->field);
            self::assertNull($e->setupDiagnostic->entryIndex);
            self::assertNull($e->setupDiagnostic->duplicateEntryIndex);
        }

        try {
            NetworkDefinition::define(
                identifier: 'dup-ver-hex',
                p2pkhVersionHex: '00',
                p2shVersionHex: '05',
                segwitHrp: 'bc',
                p2pkhPublicVersionHex: '31323334',
                p2shP2wpkhPublicVersionHex: '31323334',
                p2wpkhPublicVersionHex: '2d313233',
            );
            self::fail('Expected duplicate-public-version-mapping INVALID_DEFINITION.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            self::assertNotNull($e->setupDiagnostic);
            self::assertSame('duplicate-public-version-mapping', $e->setupDiagnostic->code);
            self::assertSame('p2shP2wpkhPublicVersionHex', $e->setupDiagnostic->field);
            self::assertNull($e->setupDiagnostic->entryIndex);
            self::assertNull($e->setupDiagnostic->duplicateEntryIndex);
        }

        // NetworkDefinitions lookup & equivalence rejections.
        self::assertSame($mainnet, $networks->get(BitcoinNetwork::MAINNET));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $networks->get(''));
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $networks->get('unknown'));
        foreach ([42, null, []] as $badIdentifier) {
            try {
                $invokeUntyped($networks->get(...), $badIdentifier);
                self::fail('Expected \TypeError for non-string/enum identifier.');
            } catch (\TypeError $e) {
                self::assertStringContainsString('$identifier', $e->getMessage());
            }
        }
        foreach (['not-obj', 42, null, []] as $badNetwork) {
            try {
                $invokeUntyped($networks->resolveEquivalent(...), $badNetwork);
                self::fail('Expected \TypeError for non-NetworkDefinition.');
            } catch (\TypeError $e) {
                self::assertStringContainsString('$network', $e->getMessage());
            }
        }
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $networks->resolveEquivalent($numericVersionNet));
        self::assertSame($mainnet, $networks->resolveEquivalent($mainnet));

        $conflictingMainnet = NetworkDefinition::define(
            identifier: 'mainnet',
            p2pkhVersionHex: '01',
            p2shVersionHex: '05',
            segwitHrp: 'bc',
            p2pkhPublicVersionHex: '0488b21e',
            p2shP2wpkhPublicVersionHex: '049d7cb2',
            p2wpkhPublicVersionHex: '04b24746',
        );
        try {
            $networks->resolveEquivalent($conflictingMainnet);
            self::fail('Expected conflicting-network-definition INVALID_DEFINITION.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            self::assertNotNull($e->setupDiagnostic);
            self::assertSame('conflicting-network-definition', $e->setupDiagnostic->code);
            self::assertSame('networks', $e->setupDiagnostic->field);
        }
    }

    public function testPointAdditionOutcomeRejectsZeroAndFieldPrimeBounds(): void
    {
        $fieldPrime = hex2bin('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f');
        $fieldPrimeMinus1 = hex2bin('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e');
        self::assertIsString($fieldPrime);
        self::assertIsString($fieldPrimeMinus1);

        foreach ([
            "\x02" . str_repeat("\x00", 32),
            "\x03" . str_repeat("\x00", 32),
            "\x02" . $fieldPrime,
            "\x03" . $fieldPrime,
            "\x02" . str_repeat("\xff", 32),
            "\x03" . str_repeat("\xff", 32),
        ] as $outOfRangePoint) {
            $this->assertThrowsReason(
                FailureReason::PROVIDER_FAILURE,
                static fn() => PointAdditionOutcome::finite($outOfRangePoint),
            );
        }

        $minX = "\x02" . str_repeat("\x00", 31) . "\x01";
        $maxX = "\x03" . $fieldPrimeMinus1;
        $minOutcome = PointAdditionOutcome::finite($minX);
        $maxOutcome = PointAdditionOutcome::finite($maxX);

        self::assertFalse($minOutcome->isInfinity());
        self::assertSame($minX, $minOutcome->compressedPublicKey());
        self::assertFalse($maxOutcome->isInfinity());
        self::assertSame($maxX, $maxOutcome->compressedPublicKey());
    }

    public function testPrimitivesExceptionStripsDiagnosticOutsideInvalidDefinition(): void
    {
        $diag = SetupDiagnostic::create(code: 'sample-code', field: 'entries', entryIndex: 1);

        foreach (FailureReason::cases() as $reason) {
            $exception = new PrimitivesException($reason, $diag);
            if ($reason === FailureReason::INVALID_DEFINITION) {
                self::assertSame($diag, $exception->setupDiagnostic);
            } else {
                self::assertNull($exception->setupDiagnostic, $reason->value);
            }
        }
    }

    public function testSetupDiagnosticExactPositiveAndNegativeBoundaries(): void
    {
        $id64 = str_repeat('a', SetupDiagnostic::MAX_ID_BYTES);
        $id65 = str_repeat('a', SetupDiagnostic::MAX_ID_BYTES + 1);

        $atMax = SetupDiagnostic::create(
            code: $id64,
            field: 'entries',
            entryIndex: 1,
            duplicateEntryIndex: SetupDiagnostic::MAX_ORDINAL,
        );
        self::assertSame($id64, $atMax->code);
        self::assertSame('entries', $atMax->field);
        self::assertSame(1, $atMax->entryIndex);
        self::assertSame(65535, $atMax->duplicateEntryIndex);

        $atMinOrdinalFlip = SetupDiagnostic::create(
            entryIndex: SetupDiagnostic::MAX_ORDINAL,
            duplicateEntryIndex: 1,
        );
        self::assertSame(65535, $atMinOrdinalFlip->entryIndex);
        self::assertSame(1, $atMinOrdinalFlip->duplicateEntryIndex);

        // Exceeding MAX_ID_BYTES, ordinal bounds, invalid codes, unknown fields, and removed legacy fields.
        $overBounds = SetupDiagnostic::create(
            code: $id65,
            field: 'notAnAllowedField',
            entryIndex: 0,
            duplicateEntryIndex: SetupDiagnostic::MAX_ORDINAL + 1,
        );
        self::assertSame('invalid-definition', $overBounds->code);
        self::assertNull($overBounds->field);
        self::assertNull($overBounds->entryIndex);
        self::assertNull($overBounds->duplicateEntryIndex);

        $otherInvalidBounds = SetupDiagnostic::create(
            entryIndex: SetupDiagnostic::MAX_ORDINAL + 1,
            duplicateEntryIndex: 0,
        );
        self::assertNull($otherInvalidBounds->entryIndex);
        self::assertNull($otherInvalidBounds->duplicateEntryIndex);

        foreach (['', 'BAD CODE', str_repeat('a', 65), "bad\ncode"] as $badCode) {
            self::assertSame('invalid-definition', SetupDiagnostic::create(code: $badCode)->code);
        }

        foreach (['flows', 'routeSpecs', 'id', 'composition', 'steps', 'occurrencePath'] as $removedField) {
            self::assertNull(SetupDiagnostic::create(field: $removedField)->field, $removedField);
        }

        foreach ([
            'compositionId',
            'stepOrdinal',
            'occurrencePath',
            'bindingSetId',
            'rootCompositionId',
        ] as $removedProperty) {
            self::assertFalse(property_exists(SetupDiagnostic::class, $removedProperty), $removedProperty);
        }

        $expectedAllowedFields = [
            'identifier',
            'p2pkhVersionHex',
            'p2shVersionHex',
            'segwitHrp',
            'p2pkhPublicVersionHex',
            'p2shP2wpkhPublicVersionHex',
            'p2wpkhPublicVersionHex',
            'networks',
            'providerBindings',
            'entries',
        ];
        foreach ($expectedAllowedFields as $allowedField) {
            self::assertSame($allowedField, SetupDiagnostic::create(field: $allowedField)->field);
        }
    }

    public function testPublicAddressResultRejectsInvalidConstructorArguments(): void
    {
        $validAddr = '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA';
        $id65 = str_repeat('a', 65);

        /** @var array<string, array{0: string, 1: string, 2: AddressPolicy, 3: array<mixed>}> $invalidCases */
        $invalidCases = [
            'empty address' => ['', 'mainnet', AddressPolicy::P2PKH, [0]],
            'address > 160 chars' => [str_repeat('1', 161), 'mainnet', AddressPolicy::P2PKH, [0]],
            'address with NUL' => ["1abc\x00def", 'mainnet', AddressPolicy::P2PKH, [0]],
            'address with newline' => ["1abc\ndef", 'mainnet', AddressPolicy::P2PKH, [0]],
            'address with space' => ['1abc def', 'mainnet', AddressPolicy::P2PKH, [0]],
            'empty networkId' => [$validAddr, '', AddressPolicy::P2PKH, [0]],
            'networkId > 64B' => [$validAddr, $id65, AddressPolicy::P2PKH, [0]],
            'invalid networkId start' => [$validAddr, '1mainnet', AddressPolicy::P2PKH, [0]],
            'empty relativePath' => [$validAddr, 'mainnet', AddressPolicy::P2PKH, []],
            'non-list relativePath int key' => [$validAddr, 'mainnet', AddressPolicy::P2PKH, [1 => 0]],
            'non-list relativePath assoc' => [$validAddr, 'mainnet', AddressPolicy::P2PKH, ['a' => 0]],
            'relativePath > 255' => [$validAddr, 'mainnet', AddressPolicy::P2PKH, array_fill(0, 256, 0)],
            'negative relativePath coord' => [$validAddr, 'mainnet', AddressPolicy::P2PKH, [-1]],
            'hardened relativePath coord' => [$validAddr, 'mainnet', AddressPolicy::P2PKH, [2147483648]],
            'non-int relativePath coord' => [$validAddr, 'mainnet', AddressPolicy::P2PKH, ['0']],
        ];

        foreach ($invalidCases as [$address, $networkId, $policy, $path]) {
            $this->assertThrowsReason(
                FailureReason::INTERNAL_FAILURE,
                static fn() => new PublicAddressResult($address, $networkId, $policy, $path),
            );
        }

        // Wrong PHP types for enum policy / array path throw native \TypeError.
        $invokeUntyped = static fn(\Closure $fn, mixed ...$args): mixed => $fn(...$args);
        $construct = static fn(string $address, string $networkId, AddressPolicy $policy, array $relativePath): PublicAddressResult => new PublicAddressResult($address, $networkId, $policy, $relativePath);
        foreach (['taproot', '', 123, null] as $badPolicy) {
            try {
                $invokeUntyped($construct, $validAddr, 'mainnet', $badPolicy, [0]);
                self::fail('Expected \TypeError for non-enum policy.');
            } catch (\TypeError $e) {
                self::assertStringContainsString('$policy', $e->getMessage());
            }
        }
        foreach (['0', 123, null, true] as $badPath) {
            try {
                $invokeUntyped($construct, $validAddr, 'mainnet', AddressPolicy::P2PKH, $badPath);
                self::fail('Expected \TypeError for non-array relativePath.');
            } catch (\TypeError $e) {
                self::assertStringContainsString('$relativePath', $e->getMessage());
            }
        }
    }

    public function testInspectionViewsEnforceLengthControlCharParityAndDepthBounds(): void
    {
        $id65 = str_repeat('a', 65);
        $validDigest = str_repeat('a', 64);
        $validInput = PortOrigin::input('request');
        $validParam = PortOrigin::parameter('network');
        $validOutput = PortOrigin::stepOutput(['stepA'], 'out');

        $validStep = new StepInspectionView(
            index: 0,
            occurrencePath: ['stepA'],
            capability: 'cap-a',
            ownership: StepOwnership::OWNED,
            securityTier: SecurityTier::PUBLIC_ONLY,
            providerContracts: ['sha256'],
            providerLabels: ['sha256' => 'php-runtime-sha256'],
            inputs: ['port' => $validInput],
            parameters: ['param' => $validParam],
            outputs: ['out'],
        );
        $ownedNoContracts = new StepInspectionView(
            index: 0,
            occurrencePath: ['stepA'],
            capability: 'cap-a',
            ownership: StepOwnership::OWNED,
            securityTier: SecurityTier::PUBLIC_ONLY,
            providerContracts: [],
            providerLabels: [],
            inputs: [],
            parameters: [],
            outputs: ['out'],
        );
        self::assertSame([], $ownedNoContracts->providerContracts);
        self::assertSame([], $ownedNoContracts->providerLabels);

        $delegatedStep = new StepInspectionView(
            index: 0,
            occurrencePath: ['stepA'],
            capability: 'cap-a',
            ownership: StepOwnership::DELEGATED,
            securityTier: SecurityTier::PUBLIC_ONLY,
            providerContracts: ['sha256'],
            providerLabels: ['sha256' => 'lbl'],
            inputs: [],
            parameters: [],
            outputs: ['out'],
        );
        self::assertSame(StepOwnership::DELEGATED, $delegatedStep->ownership);
        self::assertSame(SecurityTier::PUBLIC_ONLY, $delegatedStep->securityTier);

        $validRoute = new RouteInspectionView(
            routeKey: 'mainnet/p2pkh',
            networkId: 'mainnet',
            policy: 'p2pkh',
            bodyContract: 'public-address',
            rootFlow: 'public-address',
            steps: [$validStep],
            outputs: ['out' => $validOutput],
        );
        self::assertSame(1, $validRoute->stepCount);

        // StepInspectionView: >64B identifiers, control chars, duplicates, delegated empty contracts, label parity, origin-map validation.
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, [$id65], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], $id65, StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], [], [], [$id65]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, ["sha\x00256"], ["sha\x00256" => 'lbl'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, ['sha256'], ['sha256' => "bad\nlabel"], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, ['sha256', 'sha256'], ['sha256' => 'lbl'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], [], [], ['out', 'out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::DELEGATED, SecurityTier::PUBLIC_ONLY, [], [], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, ['sha256', 'ripemd160'], ['sha256' => 'lbl'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, ['sha256'], ['sha256' => 'lbl', 'ripemd160' => 'lbl2'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, ['sha256'], ['ripemd160' => 'lbl'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], ["bad\x00key" => $validInput], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], [], ["bad\nkey" => $validParam], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], ['port' => 'not-an-origin'], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], [], ['param' => $validInput, 'param2' => 'not-an-origin'], ['out']));

        // RouteInspectionView: >64B identifiers, control-char descriptor keys, route-key parity, step-index parity.
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView($id65 . '/p2pkh', $id65, 'p2pkh', 'body', 'root', [$validStep], ['out' => $validOutput]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/' . $id65, 'mainnet', $id65, 'body', 'root', [$validStep], ['out' => $validOutput]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', $id65, 'root', [$validStep], ['out' => $validOutput]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'body', $id65, [$validStep], ['out' => $validOutput]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'body', 'root', [$validStep], ['out' => ["k\x00" => $validOutput]]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('testnet/p2pkh', 'mainnet', 'p2pkh', 'body', 'root', [$validStep], ['out' => $validOutput]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'body', 'root', [$validStep], ['out' => 'not-an-origin']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'body', 'root', [], ['out' => $validOutput]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView(
            'mainnet/p2pkh',
            'mainnet',
            'p2pkh',
            'body',
            'root',
            [new StepInspectionView(1, ['stepA'], 'cap-a', StepOwnership::OWNED, SecurityTier::PUBLIC_ONLY, [], [], [], [], ['out'])],
            ['out' => $validOutput],
        ));

        // AssemblyInspectionView: >64B identifiers and control chars in providerBindings.
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView($id65, 'rev-1', SecurityTier::PUBLIC_ONLY, $validDigest, 'prelude', ['mainnet/p2pkh'], ['sha256' => 'lbl'], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', $id65, SecurityTier::PUBLIC_ONLY, $validDigest, 'prelude', ['mainnet/p2pkh'], ['sha256' => 'lbl'], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', 'rev-1', SecurityTier::PUBLIC_ONLY, $validDigest, $id65, ['mainnet/p2pkh'], ['sha256' => 'lbl'], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', 'rev-1', SecurityTier::PUBLIC_ONLY, $validDigest, 'prelude', ['mainnet/p2pkh'], ["sha\x00256" => 'lbl'], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', 'rev-1', SecurityTier::PUBLIC_ONLY, $validDigest, 'prelude', ['mainnet/p2pkh'], ['sha256' => "lbl\nctrl"], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', 'rev-1', SecurityTier::PUBLIC_ONLY, $validDigest, 'prelude', ['mainnet/p2pkh'], ['sha256' => 'lbl with space'], ['mainnet/p2pkh' => $validRoute]));

        // PortOrigin factory validation: identifiers <= 64B, occurrencePath shape/segments, projection depth <= 32.
        $inputOrigin = PortOrigin::input('request');
        self::assertSame(PortOriginKind::INPUT, $inputOrigin->kind);
        self::assertSame('request', $inputOrigin->port);
        self::assertNull($inputOrigin->occurrencePath);
        self::assertNull($inputOrigin->source);
        self::assertNull($inputOrigin->field);

        $parameterOrigin = PortOrigin::parameter('network');
        self::assertSame(PortOriginKind::PARAMETER, $parameterOrigin->kind);
        self::assertSame('network', $parameterOrigin->port);
        self::assertNull($parameterOrigin->occurrencePath);
        self::assertNull($parameterOrigin->source);
        self::assertNull($parameterOrigin->field);

        $path = ['stepA', 'stepB'];
        $stepOutputOrigin = PortOrigin::stepOutput($path, 'out');
        $path[] = 'mutated';
        self::assertSame(PortOriginKind::STEP_OUTPUT, $stepOutputOrigin->kind);
        self::assertSame('out', $stepOutputOrigin->port);
        self::assertSame(['stepA', 'stepB'], $stepOutputOrigin->occurrencePath);
        self::assertNull($stepOutputOrigin->source);
        self::assertNull($stepOutputOrigin->field);

        $projectionOrigin = PortOrigin::fieldProjection($inputOrigin, 'relativePath');
        self::assertSame(PortOriginKind::FIELD_PROJECTION, $projectionOrigin->kind);
        self::assertSame('relativePath', $projectionOrigin->field);
        self::assertNull($projectionOrigin->port);
        self::assertNull($projectionOrigin->occurrencePath);
        self::assertSame($inputOrigin, $projectionOrigin->source);

        foreach (['', $id65, '1port', "bad\nport", "bad\x00port"] as $badIdentifier) {
            $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => PortOrigin::input($badIdentifier));
            $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => PortOrigin::parameter($badIdentifier));
            $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => PortOrigin::stepOutput(['stepA'], $badIdentifier));
            $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => PortOrigin::fieldProjection(PortOrigin::input('request'), $badIdentifier));
        }

        $invokeUntyped = static fn(\Closure $fn, mixed ...$args): mixed => $fn(...$args);
        /** @var list<array<mixed>> $badOccurrencePaths */
        $badOccurrencePaths = [
            [],
            ['a' => 'seg'],
            [1 => 'seg'],
            [''],
            [$id65],
            [123],
            ['valid', $id65],
        ];
        foreach ($badOccurrencePaths as $badOccurrencePath) {
            $this->assertThrowsReason(
                FailureReason::INTERNAL_FAILURE,
                static fn() => $invokeUntyped(PortOrigin::stepOutput(...), $badOccurrencePath, 'out'),
            );
        }

        $cursor = PortOrigin::input('request');
        for ($depth = 1; $depth <= 32; ++$depth) {
            $next = PortOrigin::fieldProjection($cursor, 'field');
            self::assertSame(PortOriginKind::FIELD_PROJECTION, $next->kind);
            self::assertSame('field', $next->field);
            self::assertNull($next->port);
            self::assertNull($next->occurrencePath);
            self::assertSame($cursor, $next->source);
            $cursor = $next;
        }
        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => PortOrigin::fieldProjection($cursor, 'field'),
        );
    }

    public function testCustomProviderLabelPropertyNeitherCrashesNorLeaksIntoInspection(): void
    {
        $uninitializedLabelSha = new UninitializedLabelSha256();
        self::assertFalse((new \ReflectionProperty($uninitializedLabelSha, 'label'))->isInitialized($uninitializedLabelSha));

        $secretLabelSha = new SecretLabelSha256();
        self::assertSame('secret-label', $secretLabelSha->label);

        $mainnet = NetworkDefinitions::shipped()->get(BitcoinNetwork::MAINNET);

        foreach ([$uninitializedLabelSha, $secretLabelSha] as $customProvider) {
            $service = DerivePublicAddress::withProviders(
                BitcoinProviders::default()->withSha256($customProvider),
            );
            $assembly = $service->inspect();
            self::assertArrayHasKey('sha256', $assembly->providerBindings);
            self::assertSame($customProvider::class, $assembly->providerBindings['sha256']);
            self::assertNotSame('secret-label', $assembly->providerBindings['sha256']);

            $route = $service->inspectRoute($mainnet, AddressPolicy::P2PKH);
            $matchedShaSteps = 0;
            foreach ($route->steps as $step) {
                if (isset($step->providerLabels['sha256'])) {
                    ++$matchedShaSteps;
                    self::assertSame($customProvider::class, $step->providerLabels['sha256']);
                }
            }
            self::assertGreaterThan(0, $matchedShaSteps);

            $derived = $service->derive(self::SLIP0132_XPUB, [0, 0], $mainnet, AddressPolicy::P2PKH);
            self::assertSame('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', $derived->address);
        }

        $defaultSha = BitcoinProviders::default()->sha256();
        $anonSha = new class ($defaultSha) implements Sha256 {
            public function __construct(private readonly Sha256 $inner) {}

            public function hash(
                #[\SensitiveParameter]
                string $bytes,
            ): string {
                return $this->inner->hash($bytes);
            }
        };
        $anonService = DerivePublicAddress::withProviders(
            BitcoinProviders::default()->withSha256($anonSha),
        );
        $anonAssembly = $anonService->inspect();
        self::assertArrayHasKey('sha256', $anonAssembly->providerBindings);
        self::assertSame(Sha256::class . '@anonymous', $anonAssembly->providerBindings['sha256']);
        self::assertStringNotContainsString("\0", $anonAssembly->providerBindings['sha256']);
        self::assertStringNotContainsString('/', $anonAssembly->providerBindings['sha256']);
    }

    public function testAll12ConcretePublicClassesRejectSerializationBehaviorally(): void
    {
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get(BitcoinNetwork::MAINNET);
        $providers = BitcoinProviders::default();
        $derive = DerivePublicAddress::default();
        $assemblyView = $derive->inspect();
        $routeView = $derive->inspectRoute($mainnet, AddressPolicy::P2PKH);
        $stepView = $routeView->steps[0];

        /** @var array<class-string, SetupDiagnostic|PrimitivesException|PortOrigin|StepInspectionView|RouteInspectionView|AssemblyInspectionView|PointAdditionOutcome|BitcoinProviders|NetworkDefinition|NetworkDefinitions|PublicAddressResult|DerivePublicAddress> $targets */
        $targets = [
            SetupDiagnostic::class => SetupDiagnostic::create(),
            PrimitivesException::class => new PrimitivesException(FailureReason::MALFORMED_INPUT),
            PortOrigin::class => PortOrigin::input('request'),
            StepInspectionView::class => $stepView,
            RouteInspectionView::class => $routeView,
            AssemblyInspectionView::class => $assemblyView,
            PointAdditionOutcome::class => PointAdditionOutcome::infinity(),
            BitcoinProviders::class => $providers,
            NetworkDefinition::class => $mainnet,
            NetworkDefinitions::class => $networks,
            PublicAddressResult::class => new PublicAddressResult(
                '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA',
                'mainnet',
                AddressPolicy::P2PKH,
                [0],
            ),
            DerivePublicAddress::class => $derive,
        ];

        self::assertCount(12, $targets);

        foreach ($targets as $cls => $obj) {
            self::assertSame($cls, $obj::class);

            $operations = [
                'serialize()' => static function () use ($obj): void {
                    serialize($obj);
                },
                '__serialize()' => static function () use ($obj): void {
                    $obj->__serialize();
                },
                '__unserialize([])' => static function () use ($obj): void {
                    $obj->__unserialize([]);
                },
                'unserialize(O:)' => static function () use ($cls): void {
                    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
                },
            ];

            $caught = 0;
            foreach ($operations as $label => $operation) {
                try {
                    $operation();
                    self::fail("Expected \\BadMethodCallException for {$cls} {$label}.");
                } catch (\BadMethodCallException $e) {
                    ++$caught;
                    self::assertNotSame('', $e->getMessage(), "{$cls} {$label}");
                }
            }
            self::assertSame(4, $caught, $cls);
        }
    }

    public function testPrimitivesExceptionTraceExcludesInternalObjects(): void
    {
        try {
            DerivePublicAddress::withProviders(
                BitcoinProviders::default()->withSegwitV0KeyHashEncoder(new SpySegwitV0Encoder()),
            );
            self::fail('Expected INVALID_DEFINITION when SegwitV0KeyHashEncoder is bound in M06.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            $this->assertNoInternalObjectsInTrace($e);
        }

        $corruptXpub = substr(self::SLIP0132_XPUB, 0, -1)
            . (str_ends_with(self::SLIP0132_XPUB, 'j') ? 'k' : 'j');
        try {
            DerivePublicAddress::default()->derive(
                $corruptXpub,
                [0],
                BitcoinNetwork::MAINNET,
                AddressPolicy::P2PKH,
            );
            self::fail('Expected MALFORMED_INPUT for corrupted xpub checksum.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::MALFORMED_INPUT, $e->reason);
            $this->assertNoInternalObjectsInTrace($e);
        }
    }

    private function assertNoInternalObjectsInTrace(PrimitivesException $e): void
    {
        self::assertNull($e->getPrevious());
        $traceString = $e->getTraceAsString();
        self::assertStringNotContainsString('Internal\\Core\\CoreException', $traceString);
        self::assertStringNotContainsString('Internal\\Core\\ProtocolPack', $traceString);

        /** @var list<string> $leaks */
        $leaks = [];
        foreach ($e->getTrace() as $frameIdx => $frame) {
            if (!isset($frame['args'])) {
                continue;
            }
            $this->collectInternalObjectsInTraceArgs($frame['args'], $leaks, "trace[{$frameIdx}][args]");
        }
        self::assertSame([], $leaks, 'Internal\\ objects found in PrimitivesException trace args: ' . implode(', ', $leaks));
    }

    /**
     * @param list<string> $leaks
     */
    private function collectInternalObjectsInTraceArgs(mixed $value, array &$leaks, string $path): void
    {
        if (is_object($value)) {
            $cls = $value::class;
            if (str_starts_with($cls, 'PayCryptoMe\\Primitives\\Internal\\')) {
                $leaks[] = "{$path} ({$cls})";
            }

            return;
        }
        if (is_array($value)) {
            foreach ($value as $key => $item) {
                $this->collectInternalObjectsInTraceArgs($item, $leaks, "{$path}[{$key}]");
            }
        }
    }

    private function assertNoCanaryLeak(\Throwable $e, string $canary): void
    {
        self::assertStringNotContainsString($canary, $e->getMessage());
        self::assertStringNotContainsString($canary, $e->getTraceAsString());
        $seenObjects = [];
        $leaks = [];
        $this->walkTraceNode($this->libraryTraceFrames($e), $canary, $seenObjects, $leaks, 'trace');
        if ($e->getPrevious() !== null) {
            $this->walkTraceNode($e->getPrevious(), $canary, $seenObjects, $leaks, 'previous');
        }
        self::assertSame([], $leaks, 'Canary leaked in exception trace: ' . implode(', ', $leaks));
    }

    /**
     * Truncates a Throwable trace at the first frame belonging to self::class so PHPUnit runner frames are never walked.
     *
     * @return list<array<string, mixed>>
     */
    private function libraryTraceFrames(\Throwable $e): array
    {
        $frames = [];
        foreach ($e->getTrace() as $frame) {
            if (($frame['class'] ?? null) === self::class) {
                break;
            }
            $frames[] = $frame;
        }

        return $frames;
    }

    /**
     * @param array<int, true> $seenObjects
     * @param list<string> $leaks
     */
    private function walkTraceNode(mixed $node, string $canary, array &$seenObjects, array &$leaks, string $path): void
    {
        if ($node instanceof \SensitiveParameterValue) {
            return;
        }
        if (is_string($node)) {
            if (str_contains($node, $canary)) {
                $leaks[] = $path;
            }

            return;
        }
        if (is_array($node)) {
            foreach ($node as $key => $value) {
                if (is_string($key) && str_contains($key, $canary)) {
                    $leaks[] = "{$path}[key]";
                }
                $this->walkTraceNode($value, $canary, $seenObjects, $leaks, "{$path}[{$key}]");
            }

            return;
        }
        if (is_object($node)) {
            $id = spl_object_id($node);
            if (isset($seenObjects[$id])) {
                return;
            }
            $seenObjects[$id] = true;
            if (str_contains($node::class, $canary)) {
                $leaks[] = "{$path}::class";
            }
            if ($node instanceof \Throwable) {
                if (str_contains($node->getMessage(), $canary)) {
                    $leaks[] = "{$path}->message";
                }
                if (str_contains($node->getTraceAsString(), $canary)) {
                    $leaks[] = "{$path}->traceAsString";
                }
                $this->walkTraceNode($this->libraryTraceFrames($node), $canary, $seenObjects, $leaks, "{$path}->trace");
                if ($node->getPrevious() !== null) {
                    $this->walkTraceNode($node->getPrevious(), $canary, $seenObjects, $leaks, "{$path}->previous");
                }
            }
            foreach (get_object_vars($node) as $prop => $val) {
                if (str_contains($prop, $canary)) {
                    $leaks[] = "{$path}->prop";
                }
                $this->walkTraceNode($val, $canary, $seenObjects, $leaks, "{$path}->{$prop}");
            }
        }
    }

    /**
     * @param \Closure(): mixed $fn
     */
    private function assertThrowsReason(FailureReason $expectedReason, \Closure $fn): void
    {
        try {
            $fn();
            self::fail("Expected PrimitivesException({$expectedReason->value}).");
        } catch (PrimitivesException $e) {
            self::assertSame($expectedReason, $e->reason);
        }
    }
}
