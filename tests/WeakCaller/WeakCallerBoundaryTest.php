<?php

declare(strict_types=0);

namespace PayCryptoMe\Primitives\Tests\WeakCaller;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Bitcoin\Address\PublicAddressResult;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;
use PHPUnit\Framework\TestCase;

final class WeakCallerBoundaryTest extends TestCase
{
    private const string SLIP0132_XPUB = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
    private const string COMPRESSED_G_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';

    public function testWeakCallerModeIsActiveLocallyWhileDeriveUsesNativeTypeErrorsAndRedaction(): void
    {
        // Prove this test file actually executes under declare(strict_types=0).
        $weakInt = static fn(int $n): int => $n;
        self::assertSame(2, $weakInt('2'));

        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get(BitcoinNetwork::MAINNET);

        // Non-coercible types throw native \TypeError naming each natively typed parameter.
        foreach ([null, []] as $badXpub) {
            $this->assertTypeError(
                'Argument #1 ($extendedPublicKey) must be of type string',
                static fn() => $service->derive($badXpub, [0], $mainnet, AddressPolicy::P2PKH),
            );
        }

        foreach ([null, 123, true, false, '0/0', self::stringable('0')] as $badPath) {
            $this->assertTypeError(
                'Argument #2 ($relativePath) must be of type array',
                static fn() => $service->derive(self::SLIP0132_XPUB, $badPath, $mainnet, AddressPolicy::P2PKH),
            );
        }

        foreach (['mainnet', 123, true, false, null, self::stringable('mainnet'), []] as $badNetwork) {
            $this->assertTypeError(
                'Argument #3 ($network) must be of type PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork|PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition',
                static fn() => $service->derive(self::SLIP0132_XPUB, [0], $badNetwork, AddressPolicy::P2PKH),
            );
        }

        foreach (['p2pkh', 123, true, false, null, self::stringable('p2pkh'), []] as $badPolicy) {
            $this->assertTypeError(
                'Argument #4 ($policy) must be of type PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy',
                static fn() => $service->derive(self::SLIP0132_XPUB, [0], $mainnet, $badPolicy),
            );
        }

        // inspectRoute() applies the same native type boundary.
        foreach (['mainnet', 123, null, []] as $badNetwork) {
            $this->assertTypeError(
                'Argument #1 ($network) must be of type PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork|PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition',
                static fn() => $service->inspectRoute($badNetwork, AddressPolicy::P2PKH),
            );
        }
        foreach (['p2pkh', 123, null, []] as $badPolicy) {
            $this->assertTypeError(
                'Argument #2 ($policy) must be of type PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy',
                static fn() => $service->inspectRoute($mainnet, $badPolicy),
            );
        }

        // #[\SensitiveParameter] redacts secret arguments from \TypeError messages and traces.
        $canaryKey = 'CANARY_XPUB_SECRET_9911';
        $canaryPath = 'CANARY_PATH_SECRET_8822';
        $typeError = $this->assertTypeError(
            'Argument #3 ($network)',
            static fn() => $service->derive($canaryKey, [$canaryPath], 'not-a-network', AddressPolicy::P2PKH),
        );
        self::assertStringNotContainsString($canaryKey, $typeError->getMessage());
        self::assertStringNotContainsString($canaryKey, $typeError->getTraceAsString());
        self::assertStringNotContainsString($canaryPath, $typeError->getTraceAsString());

        $deriveFrameFound = false;
        foreach ($typeError->getTrace() as $frame) {
            if (($frame['function'] ?? null) === 'derive') {
                $deriveFrameFound = true;
                self::assertInstanceOf(\SensitiveParameterValue::class, $frame['args'][0] ?? null);
                self::assertInstanceOf(\SensitiveParameterValue::class, $frame['args'][1] ?? null);
            }
        }
        self::assertTrue($deriveFrameFound);
    }

    public function testWeakCallerScalarCoercionOccursBeforeLibraryValidation(): void
    {
        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get(BitcoinNetwork::MAINNET);

        // Explicit boundary: int 123 coerces to '123', then fails library validation with MALFORMED_INPUT.
        $this->assertPrimitivesReason(
            FailureReason::MALFORMED_INPUT,
            static fn() => $service->derive(123, [0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH),
        );
        foreach ([true, false] as $badXpub) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive($badXpub, [0], $mainnet, AddressPolicy::P2PKH),
            );
        }

        // Stringable coerces to a valid string under weak mode.
        $stringableResult = $service->derive(self::stringable(self::SLIP0132_XPUB), [0, 0], $mainnet, AddressPolicy::P2PKH);
        self::assertSame('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', $stringableResult->address);
        self::assertSame('mainnet', $stringableResult->networkId);
        self::assertSame(AddressPolicy::P2PKH, $stringableResult->policy);
        self::assertSame([0, 0], $stringableResult->relativePath);

        $enumNetworkResult = $service->derive(self::SLIP0132_XPUB, [0, 0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
        self::assertSame($stringableResult->address, $enumNetworkResult->address);

        // Invalid $relativePath contents are rejected with PATH_BOUNDS after native array type admission.
        $badPaths = [
            [],
            [1 => 0],
            ['a' => 0],
            ['0'],
            [true],
            [false],
            [1.0],
            [self::stringable('0')],
            [-1],
            [2147483648],
            array_fill(0, 256, 0),
        ];
        foreach ($badPaths as $badPath) {
            $this->assertPrimitivesReason(
                FailureReason::PATH_BOUNDS,
                static fn() => $service->derive(self::SLIP0132_XPUB, $badPath, $mainnet, AddressPolicy::P2PKH),
            );
        }
    }

    public function testWeakCallerNetworkDefinitionAndCatalogBoundaries(): void
    {
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get(BitcoinNetwork::MAINNET);
        self::assertSame('mainnet', $mainnet->identifier);

        // Weak mode coerces Stringable arguments for define() named parameters.
        $weakDef = NetworkDefinition::define(
            identifier: self::stringable('regtest'),
            p2pkhVersionHex: self::stringable('6f'),
            p2shVersionHex: self::stringable('c4'),
            segwitHrp: self::stringable('bcrt'),
            p2pkhPublicVersionHex: self::stringable('043587cf'),
            p2shP2wpkhPublicVersionHex: self::stringable('044a5262'),
            p2wpkhPublicVersionHex: self::stringable('045f1cf6'),
        );
        self::assertSame('regtest', $weakDef->identifier);
        self::assertSame('6f', $weakDef->p2pkhVersionHex);
        self::assertSame('c4', $weakDef->p2shVersionHex);
        self::assertSame('bcrt', $weakDef->segwitHrp);
        self::assertSame("\x6f", $weakDef->p2pkhVersionBytes());
        self::assertSame("\xc4", $weakDef->p2shVersionBytes());
        self::assertSame(AddressPolicy::P2PKH, $weakDef->policyForPublicVersionBytes("\x04\x35\x87\xcf"));

        // Coercion happens before validation: int 0 becomes '0', then fails the two-hex-char rule.
        try {
            NetworkDefinition::define(
                identifier: 'regtest',
                p2pkhVersionHex: 0,
                p2shVersionHex: 'c4',
                segwitHrp: 'bcrt',
                p2pkhPublicVersionHex: '043587cf',
                p2shP2wpkhPublicVersionHex: '044a5262',
                p2wpkhPublicVersionHex: '045f1cf6',
            );
            self::fail('Expected invalid-p2pkh-version INVALID_DEFINITION.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            self::assertNotNull($e->setupDiagnostic);
            self::assertSame('invalid-p2pkh-version', $e->setupDiagnostic->code);
            self::assertSame('p2pkhVersionHex', $e->setupDiagnostic->field);
        }

        foreach (['', '1bad', str_repeat('a', 65)] as $badIdentifier) {
            try {
                NetworkDefinition::define(
                    identifier: $badIdentifier,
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
            }
        }

        // Non-coercible define() arguments throw native \TypeError naming the named parameter.
        $this->assertTypeError(
            'Argument #1 ($identifier) must be of type string',
            static fn() => NetworkDefinition::define(
                identifier: [],
                p2pkhVersionHex: '00',
                p2shVersionHex: '05',
                segwitHrp: 'bc',
                p2pkhPublicVersionHex: '0488b21e',
                p2shP2wpkhPublicVersionHex: '049d7cb2',
                p2wpkhPublicVersionHex: '04b24746',
            ),
        );
        $this->assertTypeError(
            'Argument #4 ($segwitHrp) must be of type string',
            static fn() => NetworkDefinition::define(
                identifier: 'regtest',
                p2pkhVersionHex: '6f',
                p2shVersionHex: 'c4',
                segwitHrp: null,
                p2pkhPublicVersionHex: '043587cf',
                p2shP2wpkhPublicVersionHex: '044a5262',
                p2wpkhPublicVersionHex: '045f1cf6',
            ),
        );

        // NetworkDefinition enum/string boundaries.
        foreach (['p2pkh', 123, null, self::stringable('p2pkh')] as $badPolicy) {
            $this->assertTypeError(
                'Argument #1 ($policy) must be of type PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy',
                static fn() => $mainnet->publicVersionBytesForPolicy($badPolicy),
            );
        }
        self::assertNull($mainnet->policyForPublicVersionBytes(1234));
        self::assertSame(
            AddressPolicy::P2PKH,
            $mainnet->policyForPublicVersionBytes(self::stringable("\x04\x88\xb2\x1e")),
        );
        foreach ([123, true, false, self::stringable('abc')] as $badVersionBytes) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $mainnet->policyForPublicVersionBytes($badVersionBytes),
            );
        }
        foreach ([[], null] as $badVersionBytes) {
            $this->assertTypeError(
                'Argument #1 ($versionBytes) must be of type string',
                static fn() => $mainnet->policyForPublicVersionBytes($badVersionBytes),
            );
        }
        self::assertTrue($mainnet->semanticallyEquals($mainnet));
        foreach (['x', 123, null, []] as $badOther) {
            $this->assertTypeError(
                'Argument #1 ($other) must be of type PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition',
                static fn() => $mainnet->semanticallyEquals($badOther),
            );
        }

        // NetworkDefinitions lookup & equivalence under weak coercion.
        self::assertSame($mainnet, $networks->get('mainnet'));
        self::assertSame($mainnet, $networks->get(BitcoinNetwork::MAINNET));
        self::assertSame($mainnet, $networks->get(self::stringable('mainnet')));
        $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $networks->get(''));
        $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $networks->get(false));
        foreach ([123, true, self::stringable('unknown')] as $badIdentifier) {
            $this->assertPrimitivesReason(FailureReason::UNSUPPORTED_INTENT, static fn() => $networks->get($badIdentifier));
        }
        foreach ([null, []] as $badIdentifier) {
            $this->assertTypeError(
                'Argument #1 ($identifier) must be of type PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork|string',
                static fn() => $networks->get($badIdentifier),
            );
        }

        self::assertSame($mainnet, $networks->resolveEquivalent($mainnet));
        foreach (['not-an-object', 123, null, []] as $badNetwork) {
            $this->assertTypeError(
                'Argument #1 ($network) must be of type PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition',
                static fn() => $networks->resolveEquivalent($badNetwork),
            );
        }
        $conflicting = NetworkDefinition::define(
            identifier: 'mainnet',
            p2pkhVersionHex: '01',
            p2shVersionHex: '05',
            segwitHrp: 'bc',
            p2pkhPublicVersionHex: '0488b21e',
            p2shP2wpkhPublicVersionHex: '049d7cb2',
            p2wpkhPublicVersionHex: '04b24746',
        );
        $this->assertPrimitivesReason(
            FailureReason::INVALID_DEFINITION,
            static fn() => $networks->resolveEquivalent($conflicting),
        );
        $unknown = NetworkDefinition::define(
            identifier: 'signet',
            p2pkhVersionHex: '6f',
            p2shVersionHex: 'c4',
            segwitHrp: 'tb',
            p2pkhPublicVersionHex: '043587cf',
            p2shP2wpkhPublicVersionHex: '044a5262',
            p2wpkhPublicVersionHex: '045f1cf6',
        );
        $this->assertPrimitivesReason(
            FailureReason::UNSUPPORTED_INTENT,
            static fn() => $networks->resolveEquivalent($unknown),
        );
    }

    public function testWeakCallerPublicAddressResultSetupDiagnosticAndTypeErrors(): void
    {
        $validAddr = '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA';

        $result = new PublicAddressResult(
            $validAddr,
            self::stringable('mainnet'),
            AddressPolicy::P2PKH,
            [0],
        );
        self::assertSame($validAddr, $result->address);
        self::assertSame('mainnet', $result->networkId);
        self::assertSame(AddressPolicy::P2PKH, $result->policy);
        self::assertSame([0], $result->relativePath);

        foreach (['p2pkh', 123, null, self::stringable('p2pkh')] as $badPolicy) {
            $this->assertTypeError(
                'Argument #3 ($policy) must be of type PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy',
                static fn() => new PublicAddressResult($validAddr, 'mainnet', $badPolicy, [0]),
            );
        }
        foreach (['0', 123, null, true, self::stringable('0')] as $badPath) {
            $this->assertTypeError(
                'Argument #4 ($relativePath) must be of type array',
                static fn() => new PublicAddressResult($validAddr, 'mainnet', AddressPolicy::P2PKH, $badPath),
            );
        }
        foreach ([
            [],
            [1 => 0],
            ['a' => 0],
            ['0'],
            [-1],
            [2147483648],
        ] as $badPath) {
            $this->assertPrimitivesReason(
                FailureReason::INTERNAL_FAILURE,
                static fn() => new PublicAddressResult($validAddr, 'mainnet', AddressPolicy::P2PKH, $badPath),
            );
        }

        // SetupDiagnostic::create() has four typed parameters: weak coercions admit numeric strings/Stringable first.
        $coercedDiag = SetupDiagnostic::create(
            code: self::stringable('custom-code'),
            field: self::stringable('entries'),
            entryIndex: '2',
            duplicateEntryIndex: '3',
        );
        self::assertSame('custom-code', $coercedDiag->code);
        self::assertSame('entries', $coercedDiag->field);
        self::assertSame(2, $coercedDiag->entryIndex);
        self::assertSame(3, $coercedDiag->duplicateEntryIndex);

        $canaryDiag = 'CANARY DIAG SECRET! 7733';
        $sanitizedDiag = SetupDiagnostic::create(
            code: $canaryDiag,
            field: self::stringable($canaryDiag),
            entryIndex: 0,
            duplicateEntryIndex: SetupDiagnostic::MAX_ORDINAL + 1,
        );
        self::assertSame('invalid-definition', $sanitizedDiag->code);
        self::assertNull($sanitizedDiag->field);
        self::assertNull($sanitizedDiag->entryIndex);
        self::assertNull($sanitizedDiag->duplicateEntryIndex);
        self::assertNull(SetupDiagnostic::create(field: 'flows')->field);
        self::assertNull(SetupDiagnostic::create(field: 'routeSpecs')->field);
        self::assertSame(65535, SetupDiagnostic::create(entryIndex: '65535')->entryIndex);
        self::assertNull(SetupDiagnostic::create(entryIndex: '65536')->entryIndex);

        $this->assertTypeError('Argument #1 ($code) must be of type string', static fn() => SetupDiagnostic::create(code: []));
        $this->assertTypeError('Argument #1 ($code) must be of type string', static fn() => SetupDiagnostic::create(code: null));
        $this->assertTypeError('Argument #2 ($field) must be of type ?string', static fn() => SetupDiagnostic::create(field: []));
        foreach (['abc', []] as $badOrdinal) {
            $this->assertTypeError(
                'Argument #3 ($entryIndex) must be of type ?int',
                static fn() => SetupDiagnostic::create(entryIndex: $badOrdinal),
            );
            $this->assertTypeError(
                'Argument #4 ($duplicateEntryIndex) must be of type ?int',
                static fn() => SetupDiagnostic::create(duplicateEntryIndex: $badOrdinal),
            );
        }

        $diagTypeError = $this->assertTypeError(
            'Argument #3 ($entryIndex)',
            static fn() => SetupDiagnostic::create(code: $canaryDiag, entryIndex: 'not-an-int'),
        );
        self::assertStringNotContainsString($canaryDiag, $diagTypeError->getMessage());
        self::assertStringNotContainsString($canaryDiag, $diagTypeError->getTraceAsString());
        $createFrameFound = false;
        foreach ($diagTypeError->getTrace() as $frame) {
            if (($frame['function'] ?? null) === 'create') {
                $createFrameFound = true;
                self::assertInstanceOf(\SensitiveParameterValue::class, $frame['args'][0] ?? null);
            }
        }
        self::assertTrue($createFrameFound);
    }

    public function testWeakCallerProviderCoercionsAndSegwitEncoderSwap(): void
    {
        $defaults = BitcoinProviders::default();
        self::assertNull($defaults->segwitV0KeyHashEncoder());

        $encoder = new class implements SegwitV0KeyHashEncoder {
            public function encode(string $hrp, string $program): string
            {
                return $hrp . ':' . bin2hex($program);
            }
        };
        $withEncoder = $defaults->withSegwitV0KeyHashEncoder($encoder);
        self::assertSame($encoder, $withEncoder->segwitV0KeyHashEncoder());
        self::assertNull($withEncoder->withSegwitV0KeyHashEncoder(null)->segwitV0KeyHashEncoder());
        foreach (['not-an-encoder', 123, [], false] as $badProvider) {
            $this->assertTypeError(
                'Argument #1 ($provider) must be of type ?PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder',
                static fn() => $defaults->withSegwitV0KeyHashEncoder($badProvider),
            );
        }
        $this->assertTypeError(
            'Argument #1 ($providers) must be of type PayCryptoMe\Primitives\Provider\BitcoinProviders',
            static fn() => DerivePublicAddress::withProviders('not-providers'),
        );

        $g = hex2bin(self::COMPRESSED_G_HEX);
        $zero32 = str_repeat("\x00", 32);

        foreach ([123, true, false] as $badPoint) {
            $this->assertPrimitivesReason(
                FailureReason::PROVIDER_FAILURE,
                static fn() => PointAdditionOutcome::finite($badPoint),
            );
        }
        $finiteFromStringable = PointAdditionOutcome::finite(self::stringable($g));
        self::assertFalse($finiteFromStringable->isInfinity());
        self::assertSame($g, $finiteFromStringable->compressedPublicKey());
        foreach ([[], null] as $badPoint) {
            $this->assertTypeError(
                'Argument #1 ($compressedPublicKey) must be of type string',
                static fn() => PointAdditionOutcome::finite($badPoint),
            );
        }

        $ecc = $defaults->secp256k1();
        self::assertSame($g, $ecc->admit(self::stringable($g)));
        foreach ([123, true, false] as $badPoint) {
            $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $ecc->admit($badPoint));
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $ecc->addScalar($badPoint, $zero32),
            );
        }
        foreach ([[], null] as $badPoint) {
            $this->assertTypeError(
                'Argument #1 ($compressedPublicKey) must be of type string',
                static fn() => $ecc->admit($badPoint),
            );
            $this->assertTypeError(
                'Argument #1 ($compressedPublicKey) must be of type string',
                static fn() => $ecc->addScalar($badPoint, $zero32),
            );
            $this->assertTypeError(
                'Argument #2 ($tweak) must be of type string',
                static fn() => $ecc->addScalar($g, $badPoint),
            );
        }
        $zeroOutcome = $ecc->addScalar(self::stringable($g), self::stringable($zero32));
        self::assertFalse($zeroOutcome->isInfinity());
        self::assertSame($g, $zeroOutcome->compressedPublicKey());
        foreach ([123, true, false, self::stringable('abc')] as $badTweak) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $ecc->addScalar($g, $badTweak),
            );
        }

        $sha = $defaults->sha256();
        $ripe = $defaults->ripemd160();
        $hmac = $defaults->hmacSha512();

        self::assertSame(hash('sha256', '123', true), $sha->hash(123));
        self::assertSame(hash('sha256', '1', true), $sha->hash(true));
        self::assertSame(hash('sha256', '', true), $sha->hash(false));
        self::assertSame(hash('sha256', 'abc', true), $sha->hash(self::stringable('abc')));
        self::assertSame(hash('ripemd160', '123', true), $ripe->hash(123));
        self::assertSame(hash('ripemd160', '1', true), $ripe->hash(true));
        self::assertSame(hash('ripemd160', '', true), $ripe->hash(false));
        self::assertSame(hash('ripemd160', 'abc', true), $ripe->hash(self::stringable('abc')));
        self::assertSame($hmac->mac('123', '1'), $hmac->mac(123, true));
        self::assertSame($hmac->mac('key', 'data'), $hmac->mac(self::stringable('key'), self::stringable('data')));
        self::assertSame(hash_hmac('sha512', '', '', true), $hmac->mac(false, false));
        foreach ([[], null] as $badBytes) {
            $this->assertTypeError('Argument #1 ($bytes) must be of type string', static fn() => $sha->hash($badBytes));
            $this->assertTypeError('Argument #1 ($bytes) must be of type string', static fn() => $ripe->hash($badBytes));
            $this->assertTypeError('Argument #1 ($key) must be of type string', static fn() => $hmac->mac($badBytes, 'data'));
            $this->assertTypeError('Argument #2 ($data) must be of type string', static fn() => $hmac->mac('key', $badBytes));
        }

        $b58 = $defaults->base58Check();
        $payload = "\x00" . str_repeat("\x00", 20);
        self::assertSame('1111111111111111111114oLvT2', $b58->encode($payload));
        self::assertSame($b58->encode($payload), $b58->encode(self::stringable($payload)));
        self::assertSame($payload, $b58->decode(self::stringable('1111111111111111111114oLvT2')));
        self::assertSame($b58->encode('123'), $b58->encode(123));
        foreach ([true, false, '111111', self::stringable('')] as $badText) {
            $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $b58->decode($badText));
        }
        $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $b58->encode(false));
        foreach ([[], null] as $badBytes) {
            $this->assertTypeError('Argument #1 ($payload) must be of type string', static fn() => $b58->encode($badBytes));
            $this->assertTypeError('Argument #1 ($text) must be of type string', static fn() => $b58->decode($badBytes));
        }
    }

    private static function stringable(string $value): \Stringable
    {
        return new class ($value) implements \Stringable {
            public function __construct(private readonly string $value) {}

            public function __toString(): string
            {
                return $this->value;
            }
        };
    }

    private function assertPrimitivesReason(FailureReason $expectedReason, \Closure $fn): void
    {
        try {
            $fn();
            self::fail("Expected PrimitivesException({$expectedReason->value}).");
        } catch (PrimitivesException $e) {
            self::assertSame($expectedReason, $e->reason);
        }
    }

    private function assertTypeError(string $messageSubstring, \Closure $fn): \TypeError
    {
        try {
            $fn();
            self::fail("Expected \\TypeError containing '{$messageSubstring}'.");
        } catch (\TypeError $e) {
            self::assertStringContainsString($messageSubstring, $e->getMessage());

            return $e;
        }
    }
}
