<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests;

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
use PayCryptoMe\Primitives\Tests\Support\SpyBase58Check;
use PayCryptoMe\Primitives\Tests\Support\SpyProviders;
use PayCryptoMe\Primitives\Tests\Support\SpySha256;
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
        unset($warm);
        gc_collect_cycles();

        $before = memory_get_usage(false);
        $fresh = DerivePublicAddress::withProviders($doubles);
        $after = memory_get_usage(false);

        $delta = $after - $before;
        self::assertLessThan(131072, $delta, "Cold setup delta {$delta} bytes exceeded 128 KiB budget.");
        self::assertSame('bitcoin-m06-p2pkh-v1', $fresh->inspect()->revisionId);
    }

    private function assertNoCanaryLeak(\Throwable $e, string $canary): void
    {
        self::assertStringNotContainsString($canary, $e->getMessage());
        self::assertStringNotContainsString($canary, $e->getTraceAsString());
        $seenObjects = [];
        $this->walkTraceNode($e->getTrace(), $canary, $seenObjects);
    }

    /**
     * @param array<int, true> $seenObjects
     */
    private function walkTraceNode(mixed $node, string $canary, array &$seenObjects): void
    {
        if ($node instanceof \SensitiveParameterValue) {
            return;
        }
        if (is_string($node)) {
            self::assertStringNotContainsString($canary, $node);

            return;
        }
        if (is_array($node)) {
            foreach ($node as $key => $value) {
                if (is_string($key)) {
                    self::assertStringNotContainsString($canary, $key);
                }
                $this->walkTraceNode($value, $canary, $seenObjects);
            }

            return;
        }
        if (is_object($node)) {
            $id = spl_object_id($node);
            if (isset($seenObjects[$id])) {
                return;
            }
            $seenObjects[$id] = true;
            self::assertStringNotContainsString($canary, $node::class);
            if ($node instanceof \Throwable) {
                self::assertStringNotContainsString($canary, $node->getMessage());
                self::assertStringNotContainsString($canary, $node->getTraceAsString());
                $this->walkTraceNode($node->getTrace(), $canary, $seenObjects);
                if ($node->getPrevious() !== null) {
                    $this->walkTraceNode($node->getPrevious(), $canary, $seenObjects);
                }
            }
            foreach (get_object_vars($node) as $prop => $val) {
                self::assertStringNotContainsString($canary, $prop);
                $this->walkTraceNode($val, $canary, $seenObjects);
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
