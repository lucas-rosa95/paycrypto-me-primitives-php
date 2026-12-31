<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Public;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Bitcoin\Address\PublicAddressResult;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;
use PayCryptoMe\Primitives\Inspection\AssemblyInspectionView;
use PayCryptoMe\Primitives\Inspection\RouteInspectionView;
use PayCryptoMe\Primitives\Inspection\StepInspectionView;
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

        self::assertSame(
            ['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'],
            AddressPolicy::ALL,
        );

        $networks = NetworkDefinitions::shipped();
        self::assertSame(['mainnet', 'testnet'], $networks->identifiers());
        $mainnet = $networks->get('mainnet');
        $testnet = $networks->get('testnet');
        self::assertSame('00', $mainnet->p2pkhVersionHex);
        self::assertSame('05', $mainnet->p2shVersionHex);
        self::assertSame('bc', $mainnet->segwitHrp);
        self::assertSame('6f', $testnet->p2pkhVersionHex);
        self::assertSame('c4', $testnet->p2shVersionHex);
        self::assertSame('tb', $testnet->segwitHrp);

        $assembly = DerivePublicAddress::default()->inspect();
        self::assertSame('bitcoin', $assembly->protocolId);
        self::assertSame('bitcoin-m06-p2pkh-v1', $assembly->revisionId);
        self::assertSame('PUBLIC_ONLY', $assembly->maxSecurityTier);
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
            AssemblyInspectionView::class,
            RouteInspectionView::class,
            StepInspectionView::class,
            BitcoinProviders::class,
            PointAdditionOutcome::class,
        ] as $cls) {
            $rc = new \ReflectionClass($cls);
            self::assertTrue($rc->isFinal(), $cls);
            self::assertTrue($rc->implementsInterface(\Serializable::class), $cls);
        }
    }

    public function testExactPublicMethodSetsAcrossAll19Symbols(): void
    {
        /** @var array<class-string, list<string>> $expectedMethods */
        $expectedMethods = [
            FailureReason::class => ['cases', 'from', 'tryFrom'],
            PrimitivesException::class => ['__construct', '__serialize', '__unserialize', 'serialize', 'unserialize'],
            SetupDiagnostic::class => ['__serialize', '__unserialize', 'create', 'serialize', 'unserialize'],
            AssemblyInspectionView::class => ['__construct', '__serialize', '__unserialize', 'serialize', 'unserialize'],
            RouteInspectionView::class => ['__construct', '__serialize', '__unserialize', 'serialize', 'unserialize'],
            StepInspectionView::class => ['__construct', '__serialize', '__unserialize', 'serialize', 'unserialize'],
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
                'serialize',
                'sha256',
                'unserialize',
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
                'serialize',
                'unserialize',
            ],
            Ripemd160::class => ['hash'],
            Secp256k1PointOperations::class => ['addScalar', 'admit'],
            SegwitV0KeyHashEncoder::class => ['encode'],
            Sha256::class => ['hash'],
            AddressPolicy::class => [],
            DerivePublicAddress::class => [
                '__serialize',
                '__unserialize',
                'default',
                'derive',
                'inspect',
                'inspectRoute',
                'serialize',
                'unserialize',
                'withProviders',
            ],
            NetworkDefinition::class => [
                '__serialize',
                '__unserialize',
                'fromEntries',
                'p2pkhVersionBytes',
                'p2shVersionBytes',
                'policyForPublicVersionBytes',
                'publicVersionBytesForPolicy',
                'publicVersionsHex',
                'semanticallyEquals',
                'serialize',
                'unserialize',
            ],
            NetworkDefinitions::class => [
                '__serialize',
                '__unserialize',
                'get',
                'identifiers',
                'resolveEquivalent',
                'serialize',
                'shipped',
                'unserialize',
            ],
            PublicAddressResult::class => ['__construct', '__serialize', '__unserialize', 'serialize', 'unserialize'],
        ];

        self::assertCount(19, $expectedMethods);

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

    public function testInspectionViewsRejectNonStringOrEmptyDescriptorKeysAndInvalidLeaves(): void
    {
        $validStep = new StepInspectionView(
            index: 0,
            occurrencePath: ['stepA'],
            capability: 'cap-a',
            ownership: 'owned',
            securityTier: 'PUBLIC_ONLY',
            providerContracts: ['sha256'],
            providerLabels: ['sha256' => 'php-runtime-sha256'],
            inputs: ['port' => ['kind' => 'root']],
            parameters: ['param' => ['kind' => 'literal']],
            outputs: ['out'],
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new StepInspectionView(
                0,
                ['stepA'],
                'cap-a',
                'owned',
                'PUBLIC_ONLY',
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
                'owned',
                'PUBLIC_ONLY',
                ['sha256'],
                ['sha256' => 'php-runtime-sha256'],
                [],
                ['param' => ['' => 'val']],
                ['out'],
            ),
        );

        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new StepInspectionView(
                0,
                ['stepA'],
                'cap-a',
                'owned',
                'PUBLIC_ONLY',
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
                1,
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
                1,
                [$validStep],
                ['out' => ['nested' => 1.5]],
            ),
        );
    }

    public function testInspectRouteParityWithDeriveStagesAndDetachedMutationSafety(): void
    {
        $service = DerivePublicAddress::default();
        $assembly = $service->inspect();
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get('mainnet');
        $testnet = $networks->get('testnet');

        $equivalentMainnet = NetworkDefinition::fromEntries([
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [
                ['04b24746', AddressPolicy::P2WPKH],
                ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
                ['0488b21e', AddressPolicy::P2PKH],
            ]],
        ]);

        $mainnetRoute = $service->inspectRoute($mainnet, AddressPolicy::P2PKH);
        $equivalentRoute = $service->inspectRoute($equivalentMainnet, AddressPolicy::P2PKH);
        $testnetRoute = $service->inspectRoute($testnet, AddressPolicy::P2PKH);

        self::assertEquals($assembly->routes['mainnet/p2pkh'], $mainnetRoute);
        self::assertEquals($mainnetRoute, $equivalentRoute);
        self::assertEquals($assembly->routes['testnet/p2pkh'], $testnetRoute);

        // Stage 1: unknown network -> UNSUPPORTED_INTENT, conflicting network -> INVALID_DEFINITION.
        $signet = NetworkDefinition::fromEntries([
            ['identifier', 'signet'],
            ['p2pkhVersion', '6f'],
            ['p2shVersion', 'c4'],
            ['segwitHrp', 'tb'],
            ['publicVersions', [
                ['043587cf', AddressPolicy::P2PKH],
                ['044a5262', AddressPolicy::P2SH_P2WPKH],
                ['045f1cf6', AddressPolicy::P2WPKH],
            ]],
        ]);
        $conflictingMainnet = NetworkDefinition::fromEntries([
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '01'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [
                ['0488b21e', AddressPolicy::P2PKH],
                ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
                ['04b24746', AddressPolicy::P2WPKH],
            ]],
        ]);

        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->inspectRoute($signet, AddressPolicy::P2PKH));
        $this->assertThrowsReason(FailureReason::INVALID_DEFINITION, static fn() => $service->inspectRoute($conflictingMainnet, AddressPolicy::P2PKH));

        // Stage 3 & 4b parity.
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $service->inspectRoute($mainnet, ''));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $service->inspectRoute($mainnet, 123));
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->inspectRoute($mainnet, 'unknown'));
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->inspectRoute($mainnet, AddressPolicy::P2SH_P2WPKH));
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->inspectRoute($testnet, AddressPolicy::P2WPKH));

        // Detached mutation safety on DTO arrays and PublicAddressResult.
        $supportedCopy = $assembly->supportedRoutes;
        $supportedCopy[] = 'mainnet/p2wpkh';
        self::assertSame(['mainnet/p2pkh', 'testnet/p2pkh'], $assembly->supportedRoutes);

        $outputsCopy = $mainnetRoute->outputs;
        $outputsCopy['injected'] = ['type' => 'evil'];
        self::assertArrayNotHasKey('injected', $mainnetRoute->outputs);

        $step0 = $mainnetRoute->steps[0];
        $inputsCopy = $step0->inputs;
        $inputsCopy['injected'] = ['type' => 'evil'];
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
        $mainnet = NetworkDefinitions::shipped()->get('mainnet');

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

        // 2. Canary inside $relativePath (wrong type + bad coordinate).
        try {
            $service->derive(self::SLIP0132_XPUB, $canaryPath, $mainnet, AddressPolicy::P2PKH);
            self::fail('Expected MALFORMED_INPUT');
        } catch (\Throwable $e) {
            $this->assertNoCanaryLeak($e, $canaryPath);
        }

        try {
            $service->derive(self::SLIP0132_XPUB, [$canaryPath], $mainnet, AddressPolicy::P2PKH);
            self::fail('Expected PATH_BOUNDS');
        } catch (\Throwable $e) {
            $this->assertNoCanaryLeak($e, $canaryPath);
        }

        // 3. \TypeError on arg #3 $network redacts args #1 and #2.
        $invokeUntyped = static function (\Closure $fn, #[\SensitiveParameter] string $k, #[\SensitiveParameter] array $p, mixed $n, string $pol): void {
            $fn($k, $p, $n, $pol);
        };
        try {
            $invokeUntyped($service->derive(...), $canaryKey, [$canaryPath], 'not-a-network', AddressPolicy::P2PKH);
            self::fail('Expected \TypeError');
        } catch (\TypeError $e) {
            $this->assertNoCanaryLeak($e, $canaryKey);
            $this->assertNoCanaryLeak($e, $canaryPath);
        }

        // 4. SetupDiagnostic::create() sanitizes canaries out of every field.
        $diag = SetupDiagnostic::create(
            code: $canaryDiag,
            compositionId: $canaryDiag,
            field: $canaryDiag,
            entryIndex: $canaryDiag,
            duplicateEntryIndex: $canaryDiag,
            stepOrdinal: $canaryDiag,
            occurrencePath: [$canaryDiag],
            bindingSetId: $canaryDiag,
            rootCompositionId: $canaryDiag,
        );
        self::assertSame('invalid-definition', $diag->code);
        self::assertNull($diag->compositionId);
        self::assertNull($diag->field);
        self::assertNull($diag->occurrencePath);
        self::assertNull($diag->bindingSetId);
        self::assertNull($diag->rootCompositionId);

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
        $mainnet = $networks->get('mainnet');
        $testnet = $networks->get('testnet');

        self::assertSame("\x00", $mainnet->p2pkhVersionBytes());
        self::assertSame("\x05", $mainnet->p2shVersionBytes());
        self::assertSame("\x6f", $testnet->p2pkhVersionBytes());
        self::assertSame("\xc4", $testnet->p2shVersionBytes());

        self::assertSame("\x04\x88\xb2\x1e", $mainnet->publicVersionBytesForPolicy(AddressPolicy::P2PKH));
        self::assertSame("\x04\x9d\x7c\xb2", $mainnet->publicVersionBytesForPolicy(AddressPolicy::P2SH_P2WPKH));
        self::assertSame("\x04\xb2\x47\x46", $mainnet->publicVersionBytesForPolicy(AddressPolicy::P2WPKH));
        self::assertNull($mainnet->publicVersionBytesForPolicy('unmapped-policy'));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $mainnet->publicVersionBytesForPolicy(''));

        self::assertSame(AddressPolicy::P2PKH, $mainnet->policyForPublicVersionBytes("\x04\x88\xb2\x1e"));
        self::assertSame(AddressPolicy::P2SH_P2WPKH, $mainnet->policyForPublicVersionBytes("\x04\x9d\x7c\xb2"));
        self::assertSame(AddressPolicy::P2WPKH, $mainnet->policyForPublicVersionBytes("\x04\xb2\x47\x46"));
        self::assertNull($mainnet->policyForPublicVersionBytes("\xde\xad\xbe\xef"));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $mainnet->policyForPublicVersionBytes("\x04\x88\xb2"));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $mainnet->policyForPublicVersionBytes("\x04\x88\xb2\x1e\x00"));

        // Numeric-ASCII 4-byte binary version keys ('31323334' = "1234", '2d313233' = "-123") must never suffer PHP int-key coercion.
        $numericVersionNet = NetworkDefinition::fromEntries([
            ['identifier', 'numeric-ver-net'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'nv'],
            ['publicVersions', [
                ['31323334', AddressPolicy::P2PKH],
                ['2d313233', AddressPolicy::P2SH_P2WPKH],
                ['30303030', AddressPolicy::P2WPKH],
            ]],
        ]);
        self::assertSame(AddressPolicy::P2PKH, $numericVersionNet->policyForPublicVersionBytes('1234'));
        self::assertSame(AddressPolicy::P2SH_P2WPKH, $numericVersionNet->policyForPublicVersionBytes('-123'));
        self::assertSame(AddressPolicy::P2WPKH, $numericVersionNet->policyForPublicVersionBytes('0000'));
        self::assertSame('1234', $numericVersionNet->publicVersionBytesForPolicy(AddressPolicy::P2PKH));
        self::assertSame('-123', $numericVersionNet->publicVersionBytesForPolicy(AddressPolicy::P2SH_P2WPKH));
        self::assertSame('0000', $numericVersionNet->publicVersionBytesForPolicy(AddressPolicy::P2WPKH));
        self::assertNull($numericVersionNet->policyForPublicVersionBytes('9999'));

        // Accurate 1-based entryIndex / duplicateEntryIndex and duplicate versionHex diagnostics.
        try {
            NetworkDefinition::fromEntries([
                ['identifier', 'dup-test'],
                ['p2pkhVersion', '00'],
                ['p2shVersion', '05'],
                ['identifier', 'dup-test-2'],
                ['segwitHrp', 'bc'],
                ['publicVersions', [
                    ['0488b21e', AddressPolicy::P2PKH],
                    ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
                    ['04b24746', AddressPolicy::P2WPKH],
                ]],
            ]);
            self::fail('Expected duplicate-network-field INVALID_DEFINITION.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            self::assertNotNull($e->setupDiagnostic);
            self::assertSame('duplicate-network-field', $e->setupDiagnostic->code);
            self::assertSame('entries', $e->setupDiagnostic->field);
            self::assertSame(1, $e->setupDiagnostic->entryIndex);
            self::assertSame(4, $e->setupDiagnostic->duplicateEntryIndex);
        }

        try {
            NetworkDefinition::fromEntries([
                ['identifier', 'dup-ver-hex'],
                ['p2pkhVersion', '00'],
                ['p2shVersion', '05'],
                ['segwitHrp', 'bc'],
                ['publicVersions', [
                    ['31323334', AddressPolicy::P2PKH],
                    ['31323334', AddressPolicy::P2SH_P2WPKH],
                    ['2d313233', AddressPolicy::P2WPKH],
                ]],
            ]);
            self::fail('Expected duplicate-public-version-mapping INVALID_DEFINITION.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            self::assertNotNull($e->setupDiagnostic);
            self::assertSame('duplicate-public-version-mapping', $e->setupDiagnostic->code);
            self::assertSame('entries', $e->setupDiagnostic->field);
            self::assertSame(5, $e->setupDiagnostic->entryIndex);
            self::assertNull($e->setupDiagnostic->duplicateEntryIndex);
        }

        // NetworkDefinitions lookup & equivalence rejections.
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $networks->get(''));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $networks->get(42));
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $networks->get('unknown'));
        $this->assertThrowsReason(FailureReason::MALFORMED_INPUT, static fn() => $networks->resolveEquivalent('not-obj'));
        $this->assertThrowsReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $networks->resolveEquivalent($numericVersionNet));
        self::assertSame($mainnet, $networks->resolveEquivalent($mainnet));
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
        $occ16 = array_fill(0, SetupDiagnostic::MAX_OCCURRENCE_SEGMENTS, 'seg');
        $occ17 = array_fill(0, SetupDiagnostic::MAX_OCCURRENCE_SEGMENTS + 1, 'seg');

        $atMax = SetupDiagnostic::create(
            code: $id64,
            compositionId: $id64,
            field: 'entries',
            entryIndex: 1,
            duplicateEntryIndex: SetupDiagnostic::MAX_ORDINAL,
            stepOrdinal: 1,
            occurrencePath: $occ16,
            bindingSetId: 'revisão',
            rootCompositionId: 'krokŠ',
        );
        self::assertSame($id64, $atMax->code);
        self::assertSame($id64, $atMax->compositionId);
        self::assertSame('entries', $atMax->field);
        self::assertSame(1, $atMax->entryIndex);
        self::assertSame(65535, $atMax->duplicateEntryIndex);
        self::assertSame(1, $atMax->stepOrdinal);
        self::assertNotNull($atMax->occurrencePath);
        self::assertCount(16, $atMax->occurrencePath);
        self::assertSame('revisão', $atMax->bindingSetId);
        self::assertSame('krokŠ', $atMax->rootCompositionId);

        $atMinOrdinalFlip = SetupDiagnostic::create(
            entryIndex: SetupDiagnostic::MAX_ORDINAL,
            duplicateEntryIndex: 1,
            stepOrdinal: SetupDiagnostic::MAX_ORDINAL,
            occurrencePath: ['revisão', 'krokŠ'],
        );
        self::assertSame(65535, $atMinOrdinalFlip->entryIndex);
        self::assertSame(1, $atMinOrdinalFlip->duplicateEntryIndex);
        self::assertSame(65535, $atMinOrdinalFlip->stepOrdinal);
        self::assertSame(['revisão', 'krokŠ'], $atMinOrdinalFlip->occurrencePath);

        // Exceeding MAX_ID_BYTES, ordinal bounds, segment limits, and unknown field.
        $overBounds = SetupDiagnostic::create(
            code: $id65,
            compositionId: $id65,
            field: 'notAnAllowedField',
            entryIndex: 0,
            duplicateEntryIndex: SetupDiagnostic::MAX_ORDINAL + 1,
            stepOrdinal: 0,
            occurrencePath: $occ17,
            bindingSetId: $id65,
            rootCompositionId: $id65,
        );
        self::assertSame('invalid-definition', $overBounds->code);
        self::assertNull($overBounds->compositionId);
        self::assertNull($overBounds->field);
        self::assertNull($overBounds->entryIndex);
        self::assertNull($overBounds->duplicateEntryIndex);
        self::assertNull($overBounds->stepOrdinal);
        self::assertNull($overBounds->occurrencePath);
        self::assertNull($overBounds->bindingSetId);
        self::assertNull($overBounds->rootCompositionId);

        $otherInvalidBounds = SetupDiagnostic::create(
            entryIndex: SetupDiagnostic::MAX_ORDINAL + 1,
            duplicateEntryIndex: 0,
            stepOrdinal: SetupDiagnostic::MAX_ORDINAL + 1,
            occurrencePath: [],
        );
        self::assertNull($otherInvalidBounds->entryIndex);
        self::assertNull($otherInvalidBounds->duplicateEntryIndex);
        self::assertNull($otherInvalidBounds->stepOrdinal);
        self::assertNull($otherInvalidBounds->occurrencePath);

        self::assertNull(SetupDiagnostic::create(occurrencePath: ['a' => 'seg'])->occurrencePath);
        self::assertNull(SetupDiagnostic::create(occurrencePath: [1 => 'seg'])->occurrencePath);
        self::assertNull(SetupDiagnostic::create(occurrencePath: ['valid', $id65])->occurrencePath);

        foreach (SetupDiagnostic::ALLOWED_FIELDS as $allowedField) {
            self::assertSame($allowedField, SetupDiagnostic::create(field: $allowedField)->field);
        }
    }

    public function testPublicAddressResultRejectsInvalidConstructorArguments(): void
    {
        $validAddr = '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA';
        $id65 = str_repeat('a', 65);

        $invalidCases = [
            'empty address' => ['', 'mainnet', AddressPolicy::P2PKH, [0]],
            'address > 160 chars' => [str_repeat('1', 161), 'mainnet', AddressPolicy::P2PKH, [0]],
            'address with NUL' => ["1abc\x00def", 'mainnet', AddressPolicy::P2PKH, [0]],
            'address with newline' => ["1abc\ndef", 'mainnet', AddressPolicy::P2PKH, [0]],
            'address with space' => ['1abc def', 'mainnet', AddressPolicy::P2PKH, [0]],
            'unknown policy' => [$validAddr, 'mainnet', 'taproot', [0]],
            'empty policy' => [$validAddr, 'mainnet', '', [0]],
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
    }

    public function testInspectionViewsEnforceLengthControlCharParityCycleAndDepthBounds(): void
    {
        $id65 = str_repeat('a', 65);
        $validDigest = str_repeat('a', 64);

        $validStep = new StepInspectionView(
            index: 0,
            occurrencePath: ['stepA'],
            capability: 'cap-a',
            ownership: 'owned',
            securityTier: 'PUBLIC_ONLY',
            providerContracts: ['sha256'],
            providerLabels: ['sha256' => 'php-runtime-sha256'],
            inputs: ['port' => ['kind' => 'root']],
            parameters: ['param' => ['kind' => 'literal']],
            outputs: ['out'],
        );
        $ownedNoContracts = new StepInspectionView(
            index: 0,
            occurrencePath: ['stepA'],
            capability: 'cap-a',
            ownership: 'owned',
            securityTier: 'PUBLIC_ONLY',
            providerContracts: [],
            providerLabels: [],
            inputs: ['port' => ['kind' => 'root']],
            parameters: [],
            outputs: ['out'],
        );
        self::assertSame([], $ownedNoContracts->providerContracts);
        self::assertSame([], $ownedNoContracts->providerLabels);

        $validRoute = new RouteInspectionView(
            routeKey: 'mainnet/p2pkh',
            networkId: 'mainnet',
            policy: 'p2pkh',
            bodyContract: 'public-address',
            rootFlow: 'public-address',
            stepCount: 1,
            steps: [$validStep],
            outputs: ['out' => ['kind' => 'output', 'port' => 'out']],
        );

        // StepInspectionView: >64B identifiers, control chars, duplicates, delegated empty contracts, label parity.
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, [$id65], 'cap-a', 'owned', 'PUBLIC_ONLY', [], [], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], $id65, 'owned', 'PUBLIC_ONLY', [], [], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', [], [], [], [], [$id65]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', ["sha\x00256"], ["sha\x00256" => 'lbl'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', ['sha256'], ['sha256' => "bad\nlabel"], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', ['sha256', 'sha256'], ['sha256' => 'lbl'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', [], [], [], [], ['out', 'out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'delegated', 'PUBLIC_ONLY', [], [], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', ['sha256', 'ripemd160'], ['sha256' => 'lbl'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', ['sha256'], ['sha256' => 'lbl', 'ripemd160' => 'lbl2'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', ['sha256'], ['ripemd160' => 'lbl'], [], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', [], [], ['port' => ["bad\x00key" => 'v']], [], ['out']));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', [], [], [], ['param' => ["bad\nkey" => 'v']], ['out']));

        // RouteInspectionView: >64B identifiers and control-char descriptor keys.
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView($id65 . '/p2pkh', $id65, 'p2pkh', 'body', 'root', 1, [$validStep], ['out' => ['kind' => 'o']]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/' . $id65, 'mainnet', $id65, 'body', 'root', 1, [$validStep], ['out' => ['kind' => 'o']]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', $id65, 'root', 1, [$validStep], ['out' => ['kind' => 'o']]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'body', $id65, 1, [$validStep], ['out' => ['kind' => 'o']]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'body', 'root', 1, [$validStep], ['out' => ["k\x00" => 'v']]));

        // AssemblyInspectionView: >64B identifiers and control chars in providerBindings.
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView($id65, 'rev-1', 'PUBLIC_ONLY', $validDigest, 'prelude', ['mainnet/p2pkh'], ['sha256' => 'lbl'], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', $id65, 'PUBLIC_ONLY', $validDigest, 'prelude', ['mainnet/p2pkh'], ['sha256' => 'lbl'], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', 'rev-1', 'PUBLIC_ONLY', $validDigest, $id65, ['mainnet/p2pkh'], ['sha256' => 'lbl'], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', 'rev-1', 'PUBLIC_ONLY', $validDigest, 'prelude', ['mainnet/p2pkh'], ["sha\x00256" => 'lbl'], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', 'rev-1', 'PUBLIC_ONLY', $validDigest, 'prelude', ['mainnet/p2pkh'], ['sha256' => "lbl\nctrl"], ['mainnet/p2pkh' => $validRoute]));
        $this->assertThrowsReason(FailureReason::INTERNAL_FAILURE, static fn() => new AssemblyInspectionView('bitcoin', 'rev-1', 'PUBLIC_ONLY', $validDigest, 'prelude', ['mainnet/p2pkh'], ['sha256' => 'lbl with space'], ['mainnet/p2pkh' => $validRoute]));

        // Circular reference & depth > 32 rejections in detachScalarTree() (both StepInspectionView & RouteInspectionView).
        $cycle = ['kind' => 'loop'];
        $cycle['self'] = &$cycle;
        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', [], [], ['port' => $cycle], [], ['out']),
        );
        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'body', 'root', 1, [$validStep], ['out' => $cycle]),
        );
        unset($cycle);

        /** @var array<string, mixed> $tooDeep */
        $tooDeep = ['leaf' => 'ok'];
        for ($d = 0; $d < 33; ++$d) {
            $tooDeep = ['nested' => $tooDeep];
        }
        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', [], [], ['port' => $tooDeep], [], ['out']),
        );
        $this->assertThrowsReason(
            FailureReason::INTERNAL_FAILURE,
            static fn() => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'body', 'root', 1, [$validStep], ['out' => $tooDeep]),
        );

        /** @var array<string, mixed> $withinDepth */
        $withinDepth = ['leaf' => 'ok'];
        for ($d = 0; $d < 30; ++$d) {
            $withinDepth = ['nested' => $withinDepth];
        }
        $acceptedStep = new StepInspectionView(0, ['stepA'], 'cap-a', 'owned', 'PUBLIC_ONLY', [], [], ['port' => $withinDepth], [], ['out']);
        self::assertArrayHasKey('port', $acceptedStep->inputs);
    }

    public function testCustomProviderLabelPropertyNeitherCrashesNorLeaksIntoInspection(): void
    {
        $uninitializedLabelSha = new UninitializedLabelSha256();
        self::assertFalse((new \ReflectionProperty($uninitializedLabelSha, 'label'))->isInitialized($uninitializedLabelSha));

        $secretLabelSha = new SecretLabelSha256();
        self::assertSame('secret-label', $secretLabelSha->label);

        $mainnet = NetworkDefinitions::shipped()->get('mainnet');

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
                mixed $bytes,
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
