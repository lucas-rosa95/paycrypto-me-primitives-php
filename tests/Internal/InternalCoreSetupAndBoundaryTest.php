<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Internal;

use PayCryptoMe\Primitives\Internal\Bitcoin\BitcoinPackBuilder;
use PayCryptoMe\Primitives\Internal\Core\AssemblyLimits;
use PayCryptoMe\Primitives\Internal\Core\BoundRoute;
use PayCryptoMe\Primitives\Internal\Core\CapabilityDescriptor;
use PayCryptoMe\Primitives\Internal\Core\CapabilityOwnership;
use PayCryptoMe\Primitives\Internal\Core\ContractSpec;
use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;
use PayCryptoMe\Primitives\Internal\Core\CoreGuards;
use PayCryptoMe\Primitives\Internal\Core\CoreIdentifiers;
use PayCryptoMe\Primitives\Internal\Core\DirectFrameExecutor;
use PayCryptoMe\Primitives\Internal\Core\FlowDefinition;
use PayCryptoMe\Primitives\Internal\Core\GenericProviderWiring;
use PayCryptoMe\Primitives\Internal\Core\NetworkSchema;
use PayCryptoMe\Primitives\Internal\Core\OriginRef;
use PayCryptoMe\Primitives\Internal\Core\ProtocolAssembly;
use PayCryptoMe\Primitives\Internal\Core\ProtocolNetworkDefinition;
use PayCryptoMe\Primitives\Internal\Core\ProtocolPack;
use PayCryptoMe\Primitives\Internal\Core\RouteSpec;
use PayCryptoMe\Primitives\Internal\Core\RuntimeCapability;
use PayCryptoMe\Primitives\Internal\Core\SecurityTier;
use PayCryptoMe\Primitives\Internal\Core\StepDefinition;
use PayCryptoMe\Primitives\Internal\Core\VerifiedFlowCatalogue;
use PayCryptoMe\Primitives\Internal\Shared\ExtendedPublicNode;
use PHPUnit\Framework\TestCase;

final class InternalCoreSetupAndBoundaryTest extends TestCase
{
    public function testDirectFrameExecutorClassifiesOwnedVsDelegatedStepFailures(): void
    {
        [$schema, $net, $wiring] = $this->minimalFixtures();
        $contract = new ContractSpec(
            id: 'echo',
            inputs: ['data' => 'payload'],
            parameters: [],
            outputs: ['out' => 'result'],
        );
        $validCap = new CapabilityDescriptor(
            id: 'step-cap',
            ownership: CapabilityOwnership::OWNED,
            providerContracts: ['dummy'],
            inputs: ['data' => ['payload' => true]],
            parameters: [],
            outputs: ['out' => 'result'],
            handler: static fn(array $in): array => ['out' => $in['data'] ?? ''],
            outputValidator: static fn(string $port, mixed $val): string => is_string($val)
                ? $val
                : throw new CoreException(CoreFailureReason::INTERNAL_FAILURE),
        );
        $routeSpec = new RouteSpec('net', 'pol-a', 'root', 'echo');
        $pack = new ProtocolPack(
            protocolId: 'proto',
            revisionId: 'rev-1',
            maxSecurityTier: SecurityTier::PUBLIC_ONLY,
            networkSchema: $schema,
            networks: [$net],
            capabilities: [$validCap],
            contracts: [$contract],
            projections: [],
            flows: [
                [
                    'id' => 'root',
                    'contract' => 'echo',
                    'steps' => [
                        [
                            'id' => 's1',
                            'capability' => 'step-cap',
                            'inputs' => ['data' => ['input' => 'data']],
                            'parameters' => [],
                        ],
                    ],
                    'outputs' => ['out' => ['step' => 's1', 'output' => 'out']],
                ],
            ],
            routeSpecs: [$routeSpec],
            requiredProviderContracts: ['dummy' => \stdClass::class],
        );

        $catalogue = VerifiedFlowCatalogue::fromPack($pack);
        $boundRoute = BoundRoute::fromVerifiedCatalogue(
            $catalogue,
            $routeSpec,
            $wiring,
            AssemblyLimits::defaultLimits(),
        );
        $allNetworks = ['net' => $net];

        $scenarios = [
            'non-array return' => [
                'handler' => static fn(): string => 'not-an-array',
                'validator' => static fn(string $p, mixed $v): mixed => $v,
                'detail' => 'invalid-step-output-map',
            ],
            'missing output port' => [
                'handler' => static fn(): array => [],
                'validator' => static fn(string $p, mixed $v): mixed => $v,
                'detail' => 'missing-step-output-port',
            ],
            'validator throws' => [
                'handler' => static fn(): array => ['out' => 'ok'],
                'validator' => static function (): never {
                    throw new \RuntimeException('validator failure');
                },
                'detail' => null,
            ],
        ];

        $ownershipCases = [
            [CapabilityOwnership::OWNED, CoreFailureReason::INTERNAL_FAILURE],
            [CapabilityOwnership::DELEGATED, CoreFailureReason::PROVIDER_FAILURE],
        ];
        foreach ($ownershipCases as [$ownership, $expectedReason]) {
            foreach ($scenarios as $label => $scenario) {
                $runtimeCap = new RuntimeCapability(
                    id: 'step-cap',
                    ownership: $ownership,
                    securityTierName: SecurityTier::PUBLIC_ONLY->name,
                    providerContracts: ['dummy'],
                    inputPorts: ['data'],
                    paramPorts: [],
                    outputPorts: ['out'],
                    handler: $scenario['handler'],
                    outputValidator: $scenario['validator'],
                );

                $this->assertCoreFailure(
                    $expectedReason,
                    static fn() => DirectFrameExecutor::execute(
                        $boundRoute,
                        ['step-cap' => $runtimeCap],
                        ['data' => 'hello'],
                        [],
                        $wiring,
                        $allNetworks,
                    ),
                    $scenario['detail'],
                    "{$ownership->value} / {$label}",
                );
            }
        }
    }

    public function testExtendedPublicNodeInvariantViolationsThrowInternalFailure(): void
    {
        $validPubKey = "\x02" . str_repeat("\x11", 32);
        $validNode = new ExtendedPublicNode(
            version: "\x04\x88\xb2\x1e",
            depth: 1,
            parentFingerprint: "\x01\x02\x03\x04",
            childNumber: 0,
            chainCode: str_repeat("\x22", 32),
            publicKey: $validPubKey,
        );
        self::assertSame($validPubKey, $validNode->projectField('publicKey'));

        $invalidConstructors = [
            'short version' => static fn() => new ExtendedPublicNode("\x04\x88\xb2", 0, "\x00\x00\x00\x00", 0, str_repeat("\x22", 32), $validPubKey),
            'negative depth' => static fn() => new ExtendedPublicNode("\x04\x88\xb2\x1e", -1, "\x00\x00\x00\x00", 0, str_repeat("\x22", 32), $validPubKey),
            'depth > 255' => static fn() => new ExtendedPublicNode("\x04\x88\xb2\x1e", 256, "\x00\x00\x00\x00", 0, str_repeat("\x22", 32), $validPubKey),
            'short parentFingerprint' => static fn() => new ExtendedPublicNode("\x04\x88\xb2\x1e", 0, "\x00\x00\x00", 0, str_repeat("\x22", 32), $validPubKey),
            'negative childNumber' => static fn() => new ExtendedPublicNode("\x04\x88\xb2\x1e", 0, "\x00\x00\x00\x00", -1, str_repeat("\x22", 32), $validPubKey),
            'childNumber > uint32' => static fn() => new ExtendedPublicNode("\x04\x88\xb2\x1e", 0, "\x00\x00\x00\x00", 4294967296, str_repeat("\x22", 32), $validPubKey),
            'short chainCode' => static fn() => new ExtendedPublicNode("\x04\x88\xb2\x1e", 0, "\x00\x00\x00\x00", 0, str_repeat("\x22", 31), $validPubKey),
            'short publicKey' => static fn() => new ExtendedPublicNode("\x04\x88\xb2\x1e", 0, "\x00\x00\x00\x00", 0, str_repeat("\x22", 32), substr($validPubKey, 0, 32)),
            'uncompressed publicKey prefix' => static fn() => new ExtendedPublicNode("\x04\x88\xb2\x1e", 0, "\x00\x00\x00\x00", 0, str_repeat("\x22", 32), "\x04" . str_repeat("\x11", 32)),
        ];

        foreach ($invalidConstructors as $label => $ctor) {
            $this->assertCoreFailure(
                CoreFailureReason::INTERNAL_FAILURE,
                $ctor,
                'invalid-extended-public-node',
                $label,
            );
        }
    }

    public function testFlowCatalogueRejectsUnknownKindFieldAndZeroStepFlowAtSetup(): void
    {
        [$schema, $net, $wiring] = $this->minimalFixtures();
        $contract = new ContractSpec(
            id: 'transform',
            inputs: ['data' => 'payload'],
            parameters: [],
            outputs: ['result' => 'payload'],
        );
        $cap = $this->makePrefixCapability('leaf-cap', 'leaf:');

        // 1. Unknown 'kind' => 'capability' key on a composition step MUST be rejected at setup with unknown-step-field.
        $packWithKindField = new ProtocolPack(
            protocolId: 'proto',
            revisionId: 'rev-1',
            maxSecurityTier: SecurityTier::PUBLIC_ONLY,
            networkSchema: $schema,
            networks: [$net],
            capabilities: [$cap],
            contracts: [$contract],
            projections: [],
            flows: [
                [
                    'id' => 'root',
                    'contract' => 'transform',
                    'steps' => [
                        [
                            'id' => 'loop',
                            'kind' => 'capability',
                            'composition' => 'root',
                            'inputs' => ['data' => ['input' => 'data']],
                            'parameters' => [],
                        ],
                    ],
                    'outputs' => ['result' => ['step' => 'loop', 'output' => 'result']],
                ],
            ],
            routeSpecs: [new RouteSpec('net', 'pol-a', 'root', 'transform')],
            requiredProviderContracts: ['dummy' => \stdClass::class],
        );

        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => ProtocolAssembly::fromPack($packWithKindField, $wiring),
            'unknown-step-field',
            'unknown kind key on composition step',
        );

        // 2. 0-step flow MUST be rejected at setup with INVALID_DEFINITION.
        $zeroStepPack = new ProtocolPack(
            protocolId: 'proto',
            revisionId: 'rev-1',
            maxSecurityTier: SecurityTier::PUBLIC_ONLY,
            networkSchema: $schema,
            networks: [$net],
            capabilities: [$cap],
            contracts: [$contract],
            projections: [],
            flows: [
                [
                    'id' => 'zero-step-root',
                    'contract' => 'transform',
                    'steps' => [],
                    'outputs' => ['result' => ['input' => 'data']],
                ],
            ],
            routeSpecs: [new RouteSpec('net', 'pol-a', 'zero-step-root', 'transform')],
            requiredProviderContracts: ['dummy' => \stdClass::class],
        );

        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => ProtocolAssembly::fromPack($zeroStepPack, $wiring),
            'steps-not-nonempty-list',
            'zero-step flow',
        );
    }

    public function testDepth2NestedIntentCompilesAndExecutesEndToEnd(): void
    {
        [$schema, $net, $wiring] = $this->minimalFixtures();
        $contract = new ContractSpec(
            id: 'transform',
            inputs: ['data' => 'payload'],
            parameters: [],
            outputs: ['result' => 'transformed'],
        );
        $leafCap = $this->makePrefixCapability('leaf-cap', 'leaf:', 'transformed');
        $altCap = $this->makePrefixCapability('leaf-alt-cap', 'alt:', 'transformed');

        $pack = new ProtocolPack(
            protocolId: 'proto',
            revisionId: 'rev-1',
            maxSecurityTier: SecurityTier::PUBLIC_ONLY,
            networkSchema: $schema,
            networks: [$net],
            capabilities: [$leafCap, $altCap],
            contracts: [$contract],
            projections: [],
            flows: [
                [
                    'id' => 'leaf',
                    'contract' => 'transform',
                    'steps' => [
                        [
                            'id' => 'run',
                            'capability' => 'leaf-cap',
                            'inputs' => ['data' => ['input' => 'data']],
                            'parameters' => [],
                        ],
                    ],
                    'outputs' => ['result' => ['step' => 'run', 'output' => 'result']],
                ],
                [
                    'id' => 'leaf-alt',
                    'contract' => 'transform',
                    'steps' => [
                        [
                            'id' => 'run',
                            'capability' => 'leaf-alt-cap',
                            'inputs' => ['data' => ['input' => 'data']],
                            'parameters' => [],
                        ],
                    ],
                    'outputs' => ['result' => ['step' => 'run', 'output' => 'result']],
                ],
                [
                    'id' => 'mid',
                    'contract' => 'transform',
                    'steps' => [
                        [
                            'id' => 'inner',
                            'intent' => 'transform',
                            'inputs' => ['data' => ['input' => 'data']],
                            'parameters' => [],
                        ],
                    ],
                    'outputs' => ['result' => ['step' => 'inner', 'output' => 'result']],
                ],
                [
                    'id' => 'root',
                    'contract' => 'transform',
                    'steps' => [
                        [
                            'id' => 'outer',
                            'composition' => 'mid',
                            'inputs' => ['data' => ['input' => 'data']],
                            'parameters' => [],
                        ],
                    ],
                    'outputs' => ['result' => ['step' => 'outer', 'output' => 'result']],
                ],
            ],
            routeSpecs: [
                new RouteSpec(
                    'net',
                    'pol-a',
                    'root',
                    'transform',
                    [['at' => ['outer', 'inner'], 'composition' => 'leaf']],
                ),
                new RouteSpec(
                    'net',
                    'pol-b',
                    'root',
                    'transform',
                    [['at' => ['outer', 'inner'], 'composition' => 'leaf-alt']],
                ),
            ],
            requiredProviderContracts: ['dummy' => \stdClass::class],
        );

        $assembly = ProtocolAssembly::fromPack($pack, $wiring);

        self::assertSame(['result' => 'leaf:hello'], $assembly->execute($net, 'pol-a', ['data' => 'hello']));
        self::assertSame(['result' => 'alt:hello'], $assembly->execute($net, 'pol-b', ['data' => 'hello']));

        $routeA = $assembly->inspectRoute('net/pol-a');
        self::assertSame(1, $routeA->stepCount);
        self::assertSame(['outer', 'inner', 'run'], $routeA->steps[0]->at);
        self::assertSame('leaf-cap', $routeA->steps[0]->capability);
        self::assertSame(CapabilityOwnership::OWNED, $routeA->steps[0]->ownership);

        $routeB = $assembly->inspectRoute('net/pol-b');
        self::assertSame(1, $routeB->stepCount);
        self::assertSame(['outer', 'inner', 'run'], $routeB->steps[0]->at);
        self::assertSame('leaf-alt-cap', $routeB->steps[0]->capability);
        self::assertSame(CapabilityOwnership::OWNED, $routeB->steps[0]->ownership);
    }

    public function testBitcoinM06DigestAndTypedFlowDtosAndOriginRefValidation(): void
    {
        $pack = BitcoinPackBuilder::buildBitcoinM06P2pkhPack();
        $catalogue = VerifiedFlowCatalogue::fromPack($pack);

        self::assertSame(BitcoinPackBuilder::M06_DIGEST, $catalogue->catalogueDigest);
        self::assertSame(['hash160', 'public-address', 'p2pkh-address'], array_keys($catalogue->indexedFlows));

        $publicAddressFlow = $catalogue->indexedFlows['public-address'] ?? null;
        self::assertInstanceOf(FlowDefinition::class, $publicAddressFlow);
        self::assertSame('public-address', $publicAddressFlow->id);
        self::assertSame('public-address', $publicAddressFlow->contract);
        self::assertCount(5, $publicAddressFlow->steps);

        $encodeStep = $publicAddressFlow->steps[3] ?? null;
        self::assertInstanceOf(StepDefinition::class, $encodeStep);
        self::assertSame('encode', $encodeStep->id);
        self::assertSame('intent', $encodeStep->kind);
        self::assertSame('key-hash-address', $encodeStep->target);
        self::assertArrayHasKey('network', $encodeStep->parameters);
        self::assertSame('pnetwork', $encodeStep->parameters['network']->toEncoded());
        self::assertArrayHasKey('result', $publicAddressFlow->outputs);
        self::assertSame("oresult\0result", $publicAddressFlow->outputs['result']->toEncoded());

        // OriginRef::fromEncoded() round-trips all 4 kinds cleanly.
        $refs = [
            OriginRef::input('request'),
            OriginRef::parameter('network'),
            OriginRef::step('admit', 'node'),
            OriginRef::projection(OriginRef::step('derive', 'node'), 'publicKey'),
        ];
        foreach ($refs as $ref) {
            self::assertEquals($ref, OriginRef::fromEncoded($ref->toEncoded()));
        }

        // OriginRef::fromRaw() rejects malformed flow source references identically.
        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => OriginRef::fromRaw('not-an-array'),
            'invalid-source-ref',
            'non-array raw ref',
        );
        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => OriginRef::fromRaw(['unknown' => 'x']),
            'unknown-reference-shape',
            'unknown raw ref key',
        );
        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => OriginRef::fromRaw(['input' => 'request', 'extra' => 'bad']),
            'unknown-reference-shape',
            'extra key on input ref',
        );
        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => OriginRef::fromRaw([
                'from' => ['from' => ['input' => 'request'], 'field' => 'inner'],
                'field' => 'outer',
            ]),
            'nested-projection',
            'nested projection ref',
        );

        foreach (['', 'xbad', 'onoseparator', 'fnoseparator'] as $badEncoded) {
            $this->assertCoreFailure(
                CoreFailureReason::INTERNAL_FAILURE,
                static fn() => OriginRef::fromEncoded($badEncoded),
                'unknown-origin-tag',
                "malformed encoded origin: {$badEncoded}",
            );
        }
    }

    public function testCoreIdentifiersRejects65ByteIdentifiers(): void
    {
        $ascii64 = str_repeat('a', CoreIdentifiers::MAX_IDENTIFIER_BYTES);
        $ascii65 = str_repeat('a', CoreIdentifiers::MAX_IDENTIFIER_BYTES + 1);
        $utf8Exact64 = str_repeat('a', 62) . 'ã';
        $utf8Over64 = str_repeat('a', 63) . 'ã';

        self::assertSame($ascii64, CoreIdentifiers::validateIdentifier($ascii64));
        self::assertSame($utf8Exact64, CoreIdentifiers::validateIdentifier($utf8Exact64));

        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => CoreIdentifiers::validateIdentifier($ascii65),
            'invalid-identifier',
            '65-byte ASCII identifier',
        );
        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => CoreIdentifiers::validateIdentifier($utf8Over64),
            'invalid-identifier',
            '65-byte UTF-8 identifier',
        );
    }

    public function testCoreGuardsValidateCallableRejectsCallStaticWithoutReflectionException(): void
    {
        $magicClass = new class {
            /**
             * @param array<mixed> $arguments
             */
            public static function __callStatic(string $name, array $arguments): mixed
            {
                return [$name, $arguments];
            }
        };

        $this->assertCoreFailure(
            CoreFailureReason::INVALID_DEFINITION,
            static fn() => CoreGuards::validateCallable([$magicClass::class, 'ghostStaticMethod']),
            'invalid-callable',
            '__callStatic magic callable',
        );
    }

    public function testProtocolPackRejectsMalformedProjectionsWithInvalidDefinition(): void
    {
        [$schema, $net] = $this->minimalFixtures();
        $contract = new ContractSpec(
            id: 'transform',
            inputs: ['data' => 'payload'],
            parameters: [],
            outputs: ['result' => 'payload'],
        );
        $cap = $this->makePrefixCapability('leaf-cap', 'leaf:');
        $validFlows = [
            [
                'id' => 'root',
                'contract' => 'transform',
                'steps' => [
                    [
                        'id' => 's1',
                        'capability' => 'leaf-cap',
                        'inputs' => ['data' => ['input' => 'data']],
                        'parameters' => [],
                    ],
                ],
                'outputs' => ['result' => ['step' => 's1', 'output' => 'result']],
            ],
        ];
        $routeSpecs = [new RouteSpec('net', 'pol-a', 'root', 'transform')];

        $malformedProjections = [
            'invalid source type' => [
                'projections' => ['1bad' => ['field' => 'target']],
                'detail' => 'invalid-projection-type',
            ],
            'non-array field map' => [
                'projections' => ['payload' => 'not-an-array'],
                'detail' => 'invalid-projection-map',
            ],
            'invalid field name' => [
                'projections' => ['payload' => ['1bad' => 'target']],
                'detail' => 'invalid-projection-field',
            ],
            'non-string target type' => [
                'projections' => ['payload' => ['field' => 123]],
                'detail' => 'invalid-projection-target',
            ],
        ];

        foreach ($malformedProjections as $label => $case) {
            $this->assertCoreFailure(
                CoreFailureReason::INVALID_DEFINITION,
                static fn() => new ProtocolPack(
                    protocolId: 'proto',
                    revisionId: 'rev-1',
                    maxSecurityTier: SecurityTier::PUBLIC_ONLY,
                    networkSchema: $schema,
                    networks: [$net],
                    capabilities: [$cap],
                    contracts: [$contract],
                    projections: $case['projections'],
                    flows: $validFlows,
                    routeSpecs: $routeSpecs,
                    requiredProviderContracts: ['dummy' => \stdClass::class],
                ),
                $case['detail'],
                $label,
            );
        }
    }

    /**
     * @return array{0: NetworkSchema, 1: ProtocolNetworkDefinition, 2: GenericProviderWiring}
     */
    private function minimalFixtures(): array
    {
        $schema = new NetworkSchema(
            requiredParameters: [
                'tag' => static fn(mixed $v): string => is_string($v)
                    ? $v
                    : throw new CoreException(CoreFailureReason::INVALID_DEFINITION),
            ],
            allowedPolicies: ['pol-a' => true, 'pol-b' => true],
            projectedParameterTypes: ['tag' => 'tag-value'],
        );
        $net = ProtocolNetworkDefinition::fromSchema($schema, 'net', ['tag' => 'v1']);
        $wiring = GenericProviderWiring::fromMap(
            ['dummy' => new \stdClass()],
            ['dummy' => \stdClass::class],
        );

        return [$schema, $net, $wiring];
    }

    private function makePrefixCapability(
        string $id,
        string $prefix,
        string $outputType = 'payload',
    ): CapabilityDescriptor {
        return new CapabilityDescriptor(
            id: $id,
            ownership: CapabilityOwnership::OWNED,
            providerContracts: ['dummy'],
            inputs: ['data' => ['payload' => true]],
            parameters: [],
            outputs: ['result' => $outputType],
            handler: static fn(array $in): array => [
                'result' => $prefix . (is_string($in['data'] ?? null) ? $in['data'] : ''),
            ],
            outputValidator: static fn(string $port, mixed $val): string => is_string($val)
                ? $val
                : throw new CoreException(CoreFailureReason::INTERNAL_FAILURE),
        );
    }

    /**
     * @param \Closure(): mixed $fn
     */
    private function assertCoreFailure(
        CoreFailureReason $expectedReason,
        \Closure $fn,
        ?string $expectedDetail = null,
        string $context = '',
    ): void {
        try {
            $fn();
            self::fail("Expected CoreException({$expectedReason->value}) {$context}.");
        } catch (CoreException $e) {
            self::assertSame($expectedReason, $e->reason, $context);
            if ($expectedDetail !== null) {
                self::assertSame($expectedDetail, $e->detailCode, $context);
            }
        }
    }
}
