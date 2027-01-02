<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Internal;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeEnvironmentCheck;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeHmacSha512;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeRipemd160;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeSha256;
use PayCryptoMe\Primitives\Internal\Adapter\Simplito\SimplitoPointValidator;
use PayCryptoMe\Primitives\Internal\Adapter\Simplito\SimplitoSecp256k1Adapter;
use PayCryptoMe\Primitives\Internal\Adapter\Tuupola\TuupolaBase58CheckAdapter;
use PayCryptoMe\Primitives\Internal\Adapter\Tuupola\TuupolaPayloadValidator;
use PayCryptoMe\Primitives\Internal\Core\CoreException;
use PayCryptoMe\Primitives\Internal\Core\CoreFailureReason;
use PayCryptoMe\Primitives\Internal\Shared\CoreProviderBridge;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Tests\Support\GmpBase58CheckAdapter;
use PayCryptoMe\Primitives\Tests\Support\SpyBase58Check;
use PayCryptoMe\Primitives\Tests\Support\SpyHmacSha512;
use PayCryptoMe\Primitives\Tests\Support\SpyRipemd160;
use PayCryptoMe\Primitives\Tests\Support\SpySecp256k1;
use PayCryptoMe\Primitives\Tests\Support\SpySha256;
use PHPUnit\Framework\TestCase;

final class AdaptersAndBoundaryResilienceTest extends TestCase
{
    private const string SLIP0132_XPUB = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
    private const string COMPRESSED_G_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    private const string SECP256K1_N_MINUS_1_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140';
    private const string SECP256K1_N_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';
    private const string FIELD_PRIME_HEX = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f';

    private const string BIP32_V5_PREFIX_04 = 'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn';
    private const string BIP32_V5_PREFIX_01 = 'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4';
    private const string BIP32_V5_OFF_CURVE_02 = 'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY';

    public function testPhpRuntimeHashAdaptersMatchKnownAnswers(): void
    {
        $sha256 = new PhpRuntimeSha256();
        $ripemd160 = new PhpRuntimeRipemd160();
        $hmac = new PhpRuntimeHmacSha512();

        self::assertSame(
            'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            bin2hex($sha256->hash('')),
        );
        self::assertSame(
            'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
            bin2hex($sha256->hash('abc')),
        );

        self::assertSame(
            '9c1185a5c5e9fc54612808977ee8f548b2258d31',
            bin2hex($ripemd160->hash('')),
        );
        self::assertSame(
            '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc',
            bin2hex($ripemd160->hash('abc')),
        );

        self::assertSame(
            '87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854',
            bin2hex($hmac->mac(str_repeat("\x0b", 20), 'Hi There')),
        );
        // RFC 4231 Test Case 2, Test Case 6 (131-byte key), Test Case 7 (131-byte key + 152-byte data).
        self::assertSame(
            '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737',
            bin2hex($hmac->mac('Jefe', 'what do ya want for nothing?')),
        );
        self::assertSame(
            '80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598',
            bin2hex($hmac->mac(str_repeat("\xaa", 131), 'Test Using Larger Than Block-Size Key - Hash Key First')),
        );
        self::assertSame(
            'e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58',
            bin2hex($hmac->mac(
                str_repeat("\xaa", 131),
                'This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.',
            )),
        );
        // Argument-order asymmetry: mac($a, $b) !== mac($b, $a).
        self::assertNotSame($hmac->mac('alpha-key', 'beta-data'), $hmac->mac('beta-data', 'alpha-key'));

        // Empty/binary/long key handling.
        self::assertSame(64, strlen($hmac->mac('', "\x00\xff")));
        self::assertSame(64, strlen($hmac->mac(str_repeat("\xaa", 140), "\x00\x01\x02")));
        self::assertSame(hash('sha256', '123', true), $sha256->hash('123'));
        self::assertSame(hash('ripemd160', '123', true), $ripemd160->hash('123'));
    }

    public function testSimplitoSecp256k1AdapterAdmitAddScalarInfinityAndValidator(): void
    {
        $adapter = new SimplitoSecp256k1Adapter();
        $g = $this->hexBin(self::COMPRESSED_G_HEX);

        self::assertSame($g, $adapter->admit($g));

        // BIP32 Vector 5 invalid points decoded from xpubs.
        $b58 = new GmpBase58CheckAdapter();
        foreach ([self::BIP32_V5_PREFIX_04, self::BIP32_V5_PREFIX_01, self::BIP32_V5_OFF_CURVE_02] as $xpub) {
            $rawPoint = substr($b58->decode($xpub), 45, 33);
            $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->admit($rawPoint));
        }

        // x=0, x=p, x>p, wrong lengths/prefixes.
        $p = $this->hexBin(self::FIELD_PRIME_HEX);
        foreach ([
            "\x02" . str_repeat("\x00", 32),
            "\x02" . $p,
            "\x02" . str_repeat("\xff", 32),
            substr($g, 0, 32),
            $g . "\x00",
            "\x04" . substr($g, 1),
        ] as $invalidPoint) {
            $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->admit($invalidPoint));
        }

        // SimplitoPointValidator::assertValidationResult() & extractCanonicalPoint() direct unit checks.
        SimplitoPointValidator::assertValidationResult(['result' => true]);
        self::assertSame(
            $g,
            SimplitoPointValidator::extractCanonicalPoint($g, self::COMPRESSED_G_HEX, new \stdClass()),
        );
        self::assertSame(
            $g,
            SimplitoPointValidator::extractCanonicalPoint($g, strtoupper(self::COMPRESSED_G_HEX), new \stdClass()),
        );

        foreach ([
            'result false' => ['result' => false],
            'non-array string' => 'ok',
            'non-array null' => null,
            'missing result key' => [],
            'missing result with extra key' => ['other' => true],
            'non-bool int result' => ['result' => 1],
            'non-bool string result' => ['result' => 'true'],
        ] as $label => $badValidation) {
            $this->assertFailure(
                FailureReason::PROVIDER_FAILURE,
                static fn() => SimplitoPointValidator::assertValidationResult($badValidation),
                "assertValidationResult: {$label}",
            );
        }

        $parsedPoint = new \stdClass();
        foreach ([
            'non-object parsedPoint string' => [self::COMPRESSED_G_HEX, 'not-an-object'],
            'non-object parsedPoint null' => [self::COMPRESSED_G_HEX, null],
            'non-string serialized' => [123, $parsedPoint],
            'short hex serialized' => [substr(self::COMPRESSED_G_HEX, 0, 64), $parsedPoint],
            'long hex serialized' => [self::COMPRESSED_G_HEX . '00', $parsedPoint],
            'invalid hex characters' => [str_repeat('g', 66), $parsedPoint],
            'non-canonical roundtrip mismatch' => [str_repeat('0', 66), $parsedPoint],
            'different point roundtrip mismatch' => ['03' . substr(self::COMPRESSED_G_HEX, 2), $parsedPoint],
        ] as $label => [$serialized, $pointObj]) {
            $this->assertFailure(
                FailureReason::PROVIDER_FAILURE,
                static fn() => SimplitoPointValidator::extractCanonicalPoint($g, $serialized, $pointObj),
                "extractCanonicalPoint: {$label}",
            );
        }

        // addScalar() with tweak 0, 1, n - 1 (real mathematical infinity), n, wrong widths.
        $zero = str_repeat("\x00", 32);
        $one = str_repeat("\x00", 31) . "\x01";
        $nMinus1 = $this->hexBin(self::SECP256K1_N_MINUS_1_HEX);
        $n = $this->hexBin(self::SECP256K1_N_HEX);

        $zeroOutcome = $adapter->addScalar($g, $zero);
        self::assertFalse($zeroOutcome->isInfinity());
        self::assertSame($g, $zeroOutcome->compressedPublicKey());

        $oneOutcome = $adapter->addScalar($g, $one);
        self::assertFalse($oneOutcome->isInfinity());
        self::assertSame(33, strlen($oneOutcome->compressedPublicKey()));
        self::assertNotSame($g, $oneOutcome->compressedPublicKey());

        $infinityOutcome = $adapter->addScalar($g, $nMinus1);
        self::assertTrue($infinityOutcome->isInfinity());
        $this->assertFailure(FailureReason::INTERNAL_FAILURE, static fn() => $infinityOutcome->compressedPublicKey());

        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->addScalar($g, $n));
        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->addScalar($g, str_repeat("\x00", 31)));
        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->addScalar($g, str_repeat("\x00", 33)));

        // PointAdditionOutcome::finite rejects bad payloads with PROVIDER_FAILURE.
        $this->assertFailure(FailureReason::PROVIDER_FAILURE, static fn() => PointAdditionOutcome::finite("\x04" . substr($g, 1)));
        $this->assertFailure(FailureReason::PROVIDER_FAILURE, static fn() => PointAdditionOutcome::finite(substr($g, 0, 32)));
    }

    public function testTuupolaBase58CheckAdapterValidationAndPayloadValidator(): void
    {
        $adapter = new TuupolaBase58CheckAdapter();

        $decodedXpub = $adapter->decode(self::SLIP0132_XPUB);
        self::assertSame(78, strlen($decodedXpub));
        self::assertSame(self::SLIP0132_XPUB, $adapter->encode($decodedXpub));

        $zeroPayload = "\x00" . str_repeat("\x00", 20);
        self::assertSame('1111111111111111111114oLvT2', $adapter->encode($zeroPayload));
        self::assertSame($zeroPayload, $adapter->decode('1111111111111111111114oLvT2'));

        // All-'1' checksum bypass regression.
        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->decode('111111'));
        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->decode('11111'));

        // Bounds checks.
        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->decode(''));
        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->decode(str_repeat('1', 161)));
        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->encode(''));
        $this->assertFailure(FailureReason::MALFORMED_INPUT, static fn() => $adapter->encode(str_repeat("\x01", 79)));

        // M04 differential re-encode rule: valid checksum -> PROVIDER_FAILURE; corrupt checksum -> MALFORMED_INPUT.
        $corruptXpub = substr(self::SLIP0132_XPUB, 0, -1)
            . (str_ends_with(self::SLIP0132_XPUB, 'j') ? 'k' : 'j');
        self::assertSame(
            FailureReason::PROVIDER_FAILURE,
            TuupolaPayloadValidator::classifyDecodeRuntimeException(self::SLIP0132_XPUB, self::SLIP0132_XPUB),
        );
        self::assertSame(
            FailureReason::PROVIDER_FAILURE,
            TuupolaPayloadValidator::classifyDecodeRuntimeException(self::SLIP0132_XPUB, null),
        );
        self::assertSame(
            FailureReason::PROVIDER_FAILURE,
            TuupolaPayloadValidator::classifyDecodeRuntimeException(self::SLIP0132_XPUB, 123),
        );
        self::assertSame(
            FailureReason::MALFORMED_INPUT,
            TuupolaPayloadValidator::classifyDecodeRuntimeException($corruptXpub, self::SLIP0132_XPUB),
        );

        // TuupolaPayloadValidator::assertDecodedBody() direct unit checks.
        TuupolaPayloadValidator::assertDecodedBody(0x00, $zeroPayload, str_repeat("\x00", 20));
        foreach ([
            'negative firstByte' => [-1, str_repeat("\x00", 20)],
            'firstByte > 255' => [256, str_repeat("\x00", 20)],
            'non-string body null' => [0x00, null],
            'non-string body int' => [0x00, 123],
            'body content mismatch' => [0x00, str_repeat("\x01", 20)],
            'body length mismatch' => [0x00, str_repeat("\x00", 19)],
            'firstByte mismatch' => [0x01, str_repeat("\x00", 20)],
        ] as $label => [$firstByte, $body]) {
            $this->assertFailure(
                FailureReason::PROVIDER_FAILURE,
                static fn() => TuupolaPayloadValidator::assertDecodedBody($firstByte, $zeroPayload, $body),
                "assertDecodedBody: {$label}",
            );
        }

        // TuupolaPayloadValidator::assertEncodedText() malformed / impossible outputs -> PROVIDER_FAILURE.
        self::assertSame(
            '1111111111111111111114oLvT2',
            TuupolaPayloadValidator::assertEncodedText($zeroPayload, '1111111111111111111114oLvT2'),
        );
        $this->assertFailure(
            FailureReason::PROVIDER_FAILURE,
            static fn() => TuupolaPayloadValidator::assertEncodedText('', '1111111111111111111114oLvT2'),
            'empty payload',
        );
        foreach ([null, 123, '0OIl', 'x', str_repeat('A', 160), "abc\x00", 'abc ', '0' . str_repeat('1', 26)] as $badOut) {
            $this->assertFailure(
                FailureReason::PROVIDER_FAILURE,
                static fn() => TuupolaPayloadValidator::assertEncodedText($zeroPayload, $badOut),
            );
        }
    }

    public function testPhpRuntimeEnvironmentCheckDetectsMissingRequirements(): void
    {
        PhpRuntimeEnvironmentCheck::verifyDefault();
        (new PhpRuntimeEnvironmentCheck())->verify();

        $allPresent = static fn(string $ext): bool => true;
        $allHashAlgos = static fn(): array => ['sha256', 'ripemd160'];
        $allHmacAlgos = static fn(): array => ['sha512'];

        (new PhpRuntimeEnvironmentCheck($allPresent, $allHashAlgos, $allHmacAlgos, 8))->verify();

        $cases = [
            'intSize 4' => new PhpRuntimeEnvironmentCheck($allPresent, $allHashAlgos, $allHmacAlgos, 4),
            'missing hash' => new PhpRuntimeEnvironmentCheck(static fn(string $e): bool => $e !== 'hash', $allHashAlgos, $allHmacAlgos, 8),
            'missing ctype' => new PhpRuntimeEnvironmentCheck(static fn(string $e): bool => $e !== 'ctype', $allHashAlgos, $allHmacAlgos, 8),
            'missing gmp' => new PhpRuntimeEnvironmentCheck(static fn(string $e): bool => $e !== 'gmp', $allHashAlgos, $allHmacAlgos, 8),
            'missing sha256' => new PhpRuntimeEnvironmentCheck($allPresent, static fn(): array => ['ripemd160'], $allHmacAlgos, 8),
            'missing ripemd160' => new PhpRuntimeEnvironmentCheck($allPresent, static fn(): array => ['sha256'], $allHmacAlgos, 8),
            'missing sha512 hmac' => new PhpRuntimeEnvironmentCheck($allPresent, $allHashAlgos, static fn(): array => ['sha256'], 8),
        ];

        foreach ($cases as $label => $check) {
            $this->assertFailure(FailureReason::ENVIRONMENT_FAILURE, static fn() => $check->verify(), $label);
        }
    }

    public function testVendorExceptionContainmentAcrossAllSwappedProviders(): void
    {
        $mainnet = NetworkDefinition::define(
            identifier: 'mainnet',
            p2pkhVersionHex: '00',
            p2shVersionHex: '05',
            segwitHrp: 'bc',
            p2pkhPublicVersionHex: '0488b21e',
            p2shP2wpkhPublicVersionHex: '049d7cb2',
            p2wpkhPublicVersionHex: '04b24746',
        );
        $vendorThrow = static function (): never {
            throw new \RuntimeException('secret vendor detail');
        };

        $providerSets = [
            'sha256' => BitcoinProviders::default()->withSha256(new SpySha256($vendorThrow)),
            'ripemd160' => BitcoinProviders::default()->withRipemd160(new SpyRipemd160($vendorThrow)),
            'hmacSha512' => BitcoinProviders::default()->withHmacSha512(new SpyHmacSha512($vendorThrow)),
            'secp256k1 admit' => BitcoinProviders::default()->withSecp256k1(new SpySecp256k1(admitHandler: $vendorThrow)),
            'secp256k1 addScalar' => BitcoinProviders::default()->withSecp256k1(new SpySecp256k1(addScalarHandler: $vendorThrow)),
            'base58 decode' => BitcoinProviders::default()->withBase58Check(new SpyBase58Check(decodeHandler: $vendorThrow)),
            'base58 encode' => BitcoinProviders::default()->withBase58Check(
                new SpyBase58Check(
                    inner: new GmpBase58CheckAdapter(),
                    encodeHandler: $vendorThrow,
                ),
            ),
        ];

        foreach ($providerSets as $label => $providers) {
            $service = DerivePublicAddress::withProviders($providers);
            try {
                $service->derive(self::SLIP0132_XPUB, [0], $mainnet, AddressPolicy::P2PKH);
                self::fail("Expected PROVIDER_FAILURE for {$label}.");
            } catch (PrimitivesException $e) {
                self::assertSame(FailureReason::PROVIDER_FAILURE, $e->reason, $label);
                self::assertSame('provider_failure', $e->getMessage(), $label);
                self::assertSame(0, $e->getCode(), $label);
                self::assertNull($e->getPrevious(), $label);
                self::assertNull($e->setupDiagnostic, $label);
            }
        }
    }

    public function testProviderBoundaryInternalStageRemapsMalformedInputAndPreservesEnvironmentFailure(): void
    {
        $mainnet = NetworkDefinitions::shipped()->get(BitcoinNetwork::MAINNET);

        $throwMalformed = static function (): never {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        };
        foreach ($this->internalStageProviderSets($throwMalformed) as $label => $providers) {
            $service = DerivePublicAddress::withProviders($providers);
            $this->assertFailure(
                FailureReason::PROVIDER_FAILURE,
                static fn() => $service->derive(self::SLIP0132_XPUB, [0], $mainnet, AddressPolicy::P2PKH),
                "INTERNAL_STAGE malformed remap: {$label}",
            );
        }

        $throwEnvironment = static function (): never {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        };
        foreach ($this->internalStageProviderSets($throwEnvironment) as $label => $providers) {
            $service = DerivePublicAddress::withProviders($providers);
            $this->assertFailure(
                FailureReason::ENVIRONMENT_FAILURE,
                static fn() => $service->derive(self::SLIP0132_XPUB, [0], $mainnet, AddressPolicy::P2PKH),
                "INTERNAL_STAGE environment preservation: {$label}",
            );
        }
    }

    public function testWrongLengthAndMutatedProviderReturnsFailWithProviderFailure(): void
    {
        $mainnet = NetworkDefinitions::shipped()->get(BitcoinNetwork::MAINNET);

        $providerSets = [
            '31B sha256' => BitcoinProviders::default()->withSha256(
                new SpySha256(static fn(): string => str_repeat("\x11", 31)),
            ),
            '19B ripemd160' => BitcoinProviders::default()->withRipemd160(
                new SpyRipemd160(static fn(): string => str_repeat("\x22", 19)),
            ),
            '63B hmacSha512' => BitcoinProviders::default()->withHmacSha512(
                new SpyHmacSha512(static fn(): string => str_repeat("\x33", 63)),
            ),
            'empty base58 decode' => BitcoinProviders::default()->withBase58Check(
                new SpyBase58Check(decodeHandler: static fn(): string => ''),
            ),
            'malformed base58 encode' => BitcoinProviders::default()->withBase58Check(
                new SpyBase58Check(
                    inner: new GmpBase58CheckAdapter(),
                    encodeHandler: static fn(): string => 'bad-0OIl-address',
                ),
            ),
            'mutated secp256k1 admit key' => BitcoinProviders::default()->withSecp256k1(
                new SpySecp256k1(
                    inner: new SimplitoSecp256k1Adapter(),
                    admitHandler: static function (string $key): string {
                        if (strlen($key) !== 33) {
                            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
                        }

                        return ($key[0] === "\x02" ? "\x03" : "\x02") . substr($key, 1);
                    },
                ),
            ),
        ];

        foreach ($providerSets as $label => $providers) {
            $service = DerivePublicAddress::withProviders($providers);
            $this->assertFailure(
                FailureReason::PROVIDER_FAILURE,
                static fn() => $service->derive(self::SLIP0132_XPUB, [0], $mainnet, AddressPolicy::P2PKH),
                $label,
            );
        }
    }

    public function testCoreProviderBridgePreservesUnsupportedVersionRoundTrip(): void
    {
        $expectedMapping = [
            [FailureReason::MALFORMED_INPUT, CoreFailureReason::MALFORMED_INPUT],
            [FailureReason::UNSUPPORTED_INTENT, CoreFailureReason::UNSUPPORTED_INTENT],
            [FailureReason::UNSUPPORTED_VERSION, CoreFailureReason::UNSUPPORTED_VERSION],
            [FailureReason::INCOMPATIBLE_INTENT, CoreFailureReason::INCOMPATIBLE_INTENT],
            [FailureReason::PATH_BOUNDS, CoreFailureReason::BOUNDS_EXCEEDED],
            [FailureReason::INVALID_CHILD, CoreFailureReason::DERIVATION_REJECTED],
            [FailureReason::INVALID_DEFINITION, CoreFailureReason::INVALID_DEFINITION],
            [FailureReason::ENVIRONMENT_FAILURE, CoreFailureReason::ENVIRONMENT_FAILURE],
            [FailureReason::PROVIDER_FAILURE, CoreFailureReason::PROVIDER_FAILURE],
            [FailureReason::INTERNAL_FAILURE, CoreFailureReason::INTERNAL_FAILURE],
        ];

        $caughtCount = 0;
        foreach ($expectedMapping as [$publicReason, $coreReason]) {
            try {
                CoreProviderBridge::invoke(static function () use ($publicReason): never {
                    throw new PrimitivesException($publicReason);
                });
            } catch (CoreException $e) {
                ++$caughtCount;
                self::assertSame($coreReason, $e->reason, $publicReason->value);
            }
        }
        self::assertSame(count($expectedMapping), $caughtCount);
    }

    /**
     * @param \Closure(): never $thrower
     * @return array<string, BitcoinProviders>
     */
    private function internalStageProviderSets(\Closure $thrower): array
    {
        return [
            'sha256' => BitcoinProviders::default()->withSha256(new SpySha256($thrower)),
            'ripemd160' => BitcoinProviders::default()->withRipemd160(new SpyRipemd160($thrower)),
            'hmacSha512' => BitcoinProviders::default()->withHmacSha512(new SpyHmacSha512($thrower)),
            'base58 encode' => BitcoinProviders::default()->withBase58Check(
                new SpyBase58Check(
                    inner: new GmpBase58CheckAdapter(),
                    encodeHandler: $thrower,
                ),
            ),
            'secp256k1 addScalar' => BitcoinProviders::default()->withSecp256k1(
                new SpySecp256k1(
                    inner: new SimplitoSecp256k1Adapter(),
                    addScalarHandler: $thrower,
                ),
            ),
        ];
    }

    private function hexBin(string $hex): string
    {
        $bin = hex2bin($hex);
        self::assertIsString($bin);

        return $bin;
    }

    /**
     * @param \Closure(): mixed $fn
     */
    private function assertFailure(FailureReason $expectedReason, \Closure $fn, string $context = ''): void
    {
        try {
            $fn();
            self::fail("Expected PrimitivesException({$expectedReason->value}) {$context}.");
        } catch (PrimitivesException $e) {
            self::assertSame($expectedReason, $e->reason, $context);
            self::assertSame($expectedReason->value, $e->getMessage(), $context);
            self::assertSame(0, $e->getCode(), $context);
            self::assertNull($e->getPrevious(), $context);
        }
    }
}
