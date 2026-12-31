<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Public;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;
use PayCryptoMe\Primitives\Tests\Support\GmpBase58CheckAdapter;
use PayCryptoMe\Primitives\Tests\Support\SpyBase58Check;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AdmissionAndPrecedenceTest extends TestCase
{
    private const string SLIP0132_XPUB = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
    private const string BIP32_V1_ROOT_XPUB = 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8';
    private const string TESTNET_TPUB = 'tpubDDfL2NTwFPJYae4hLev6qSEJNWB7of1mJreoK32H1t96fLTbDXho74vzuSG56div6cLQHkNjiDpmz5AX1xYsRQeAmLHTjGkS16psNfh4WCC';
    private const string MAINNET_YPUB = 'ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDWCxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP';
    private const string MAINNET_ZPUB = 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
    private const string TESTNET_UPUB = 'upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGNF8DehrnHtv21XXEMYRUocHqguyjknFHYfgY';

    private const string BIP32_V5_PREFIX_04 = 'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn';
    private const string BIP32_V5_PREFIX_01 = 'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4';
    private const string BIP32_V5_OFF_CURVE_02 = 'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY';

    private const string COMPRESSED_G_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    private const string FIELD_PRIME_HEX = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f';

    public function testStrictM02O06CompoundFaultPrecedence(): void
    {
        $service = DerivePublicAddress::default();
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get('mainnet');
        $testnet = $networks->get('testnet');
        $signet = $this->buildSignetProfile();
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

        // Stage 1 (unknown network) beats Stage 2 (bad path), Stage 3 (bad policy), Stage 4 (empty xpub).
        $this->assertDeriveFails(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->derive('', [], $signet, ''));
        // Stage 1 (conflicting network) beats Stage 2/3/4.
        $this->assertDeriveFails(FailureReason::INVALID_DEFINITION, static fn() => $service->derive('', [], $conflictingMainnet, ''));

        // Stage 2 (path bounds) beats Stage 3 (unsupported policy) and Stage 4 (empty xpub).
        $this->assertDeriveFails(FailureReason::PATH_BOUNDS, static fn() => $service->derive('', [], $mainnet, 'unknown-policy'));
        // Stage 2 (non-array path -> MALFORMED_INPUT) beats Stage 3 (unsupported policy).
        $this->assertDeriveFails(FailureReason::MALFORMED_INPUT, static fn() => $service->derive(self::SLIP0132_XPUB, '0/0', $mainnet, 'unknown-policy'));

        // Stage 3 (unsupported policy) beats Stage 4 (empty xpub).
        $this->assertDeriveFails(FailureReason::UNSUPPORTED_INTENT, static fn() => $service->derive('', [0], $mainnet, 'unknown-policy'));
        // Stage 3 (malformed empty policy) beats Stage 4 (empty xpub? Both MALFORMED_INPUT) & Stage 4b.
        $this->assertDeriveFails(FailureReason::MALFORMED_INPUT, static fn() => $service->derive('valid-shape', [0], $mainnet, ''));

        // Stage 4 (bad xpub shape) beats Stage 4b (inactive route).
        $base58Spy = new SpyBase58Check();
        $spiedService = DerivePublicAddress::withProviders(
            BitcoinProviders::default()->withBase58Check($base58Spy),
        );
        $this->assertDeriveFails(
            FailureReason::MALFORMED_INPUT,
            static fn() => $spiedService->derive("bad key\n", [0], $mainnet, AddressPolicy::P2WPKH),
        );
        self::assertSame(0, $base58Spy->decodeCalls);

        // Stage 4b (inactive route) beats Stage 5 (garbage xpub).
        $this->assertDeriveFails(
            FailureReason::UNSUPPORTED_INTENT,
            static fn() => $spiedService->derive('garbage-0OIl-invalid-checksum', [0], $testnet, AddressPolicy::P2SH_P2WPKH),
        );
        self::assertSame(0, $base58Spy->decodeCalls);

        // Stage 6 (unsupported version) beats Stage 7 (invalid point prefix 0x04 / off-curve).
        $xprvWithInvalidPoint = $this->encodeRawExtendedKey(
            versionHex: '0488ade4',
            depth: 0,
            parentFp: "\x00\x00\x00\x00",
            childNumber: 0,
            chainCode: str_repeat("\x11", 32),
            rawPubKeyBytes: "\x04" . str_repeat("\x00", 32),
        );
        $unknownVerWithInvalidPoint = $this->encodeRawExtendedKey(
            versionHex: 'deadbeef',
            depth: 0,
            parentFp: "\x00\x00\x00\x00",
            childNumber: 0,
            chainCode: str_repeat("\x11", 32),
            rawPubKeyBytes: "\x01" . str_repeat("\x00", 32),
        );
        $this->assertDeriveFails(FailureReason::UNSUPPORTED_VERSION, static fn() => $service->derive($xprvWithInvalidPoint, [0], $mainnet, AddressPolicy::P2PKH));
        $this->assertDeriveFails(FailureReason::UNSUPPORTED_VERSION, static fn() => $service->derive($unknownVerWithInvalidPoint, [0], $mainnet, AddressPolicy::P2PKH));

        // Stage 7 (invalid point) beats Stage 8 (wrong network / incompatible intent).
        $tpubWithInvalidPoint = $this->encodeRawExtendedKey(
            versionHex: '043587cf',
            depth: 0,
            parentFp: "\x00\x00\x00\x00",
            childNumber: 0,
            chainCode: str_repeat("\x11", 32),
            rawPubKeyBytes: "\x04" . str_repeat("\x22", 32),
        );
        $this->assertDeriveFails(FailureReason::MALFORMED_INPUT, static fn() => $service->derive($tpubWithInvalidPoint, [0], $mainnet, AddressPolicy::P2PKH));

        // Stage 8 (wrong network: valid tpub at depth 255 on mainnet) beats Stage 9 (depth overflow).
        $tpubDepth255 = $this->encodeRawExtendedKey(
            versionHex: '043587cf',
            depth: 255,
            parentFp: "\x11\x22\x33\x44",
            childNumber: 0,
            chainCode: str_repeat("\x11", 32),
            rawPubKeyBytes: $this->hexBin(self::COMPRESSED_G_HEX),
        );
        $this->assertDeriveFails(FailureReason::INCOMPATIBLE_INTENT, static fn() => $service->derive($tpubDepth255, [0], $mainnet, AddressPolicy::P2PKH));
    }

    /**
     * @return array<string, array{xpub: string}>
     */
    public static function bip32Vector5InvalidPointsProvider(): array
    {
        return [
            'prefix 04' => ['xpub' => self::BIP32_V5_PREFIX_04],
            'prefix 01' => ['xpub' => self::BIP32_V5_PREFIX_01],
            'off-curve 02' => ['xpub' => self::BIP32_V5_OFF_CURVE_02],
        ];
    }

    #[DataProvider('bip32Vector5InvalidPointsProvider')]
    public function testRejectsBip32Vector5InvalidPublicPoints(string $xpub): void
    {
        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get('mainnet');

        $this->assertDeriveFails(
            FailureReason::MALFORMED_INPUT,
            static fn() => $service->derive($xpub, [0], $mainnet, AddressPolicy::P2PKH),
        );
    }

    public function testRejectsZeroFieldPrimeAndAboveFieldPrimeCoordinates(): void
    {
        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get('mainnet');
        $xZero = str_repeat("\x00", 32);
        $xPrime = $this->hexBin(self::FIELD_PRIME_HEX);
        $xAbovePrime = str_repeat("\xff", 32);

        foreach ([$xZero, $xPrime, $xAbovePrime] as $xBytes) {
            $badKey = $this->encodeRawExtendedKey(
                versionHex: '0488b21e',
                depth: 0,
                parentFp: "\x00\x00\x00\x00",
                childNumber: 0,
                chainCode: str_repeat("\x11", 32),
                rawPubKeyBytes: "\x02" . $xBytes,
            );
            $this->assertDeriveFails(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive($badKey, [0], $mainnet, AddressPolicy::P2PKH),
            );
        }
    }

    public function testRejectsRootMetadataViolationsAndInvalidPayloadLengths(): void
    {
        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get('mainnet');
        $gBytes = $this->hexBin(self::COMPRESSED_G_HEX);

        $badParentFp = $this->encodeRawExtendedKey(
            versionHex: '0488b21e',
            depth: 0,
            parentFp: "\x00\x00\x00\x01",
            childNumber: 0,
            chainCode: str_repeat("\x11", 32),
            rawPubKeyBytes: $gBytes,
        );
        $badChildNum = $this->encodeRawExtendedKey(
            versionHex: '0488b21e',
            depth: 0,
            parentFp: "\x00\x00\x00\x00",
            childNumber: 1,
            chainCode: str_repeat("\x11", 32),
            rawPubKeyBytes: $gBytes,
        );

        $validPayload = $this->hexBin('0488b21e')
            . "\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            . str_repeat("\x11", 32)
            . $gBytes;
        $b58 = new GmpBase58CheckAdapter();
        $payload77 = $b58->encode(substr($validPayload, 0, 77));
        $payload79 = $this->encodeUnboundedBase58Check($validPayload . "\x00");

        // Direct 79-byte raw payload via SpyBase58Check to cover exact 79B rejection boundary.
        $spy79 = new SpyBase58Check(decodeHandler: static fn(): string => $validPayload . "\x00");
        $spiedService79 = DerivePublicAddress::withProviders(
            BitcoinProviders::default()->withBase58Check($spy79),
        );

        $this->assertDeriveFails(FailureReason::MALFORMED_INPUT, static fn() => $service->derive($badParentFp, [0], $mainnet, AddressPolicy::P2PKH));
        $this->assertDeriveFails(FailureReason::MALFORMED_INPUT, static fn() => $service->derive($badChildNum, [0], $mainnet, AddressPolicy::P2PKH));
        $this->assertDeriveFails(FailureReason::MALFORMED_INPUT, static fn() => $service->derive($payload77, [0], $mainnet, AddressPolicy::P2PKH));
        $this->assertDeriveFails(FailureReason::MALFORMED_INPUT, static fn() => $service->derive($payload79, [0], $mainnet, AddressPolicy::P2PKH));
        $this->assertDeriveFails(FailureReason::MALFORMED_INPUT, static fn() => $spiedService79->derive(self::SLIP0132_XPUB, [0], $mainnet, AddressPolicy::P2PKH));
    }

    /**
     * @return array<string, array{xpub: string, networkId: string}>
     */
    public static function crossIntentKeysProvider(): array
    {
        return [
            'tpub on mainnet' => ['xpub' => self::TESTNET_TPUB, 'networkId' => 'mainnet'],
            'xpub on testnet' => ['xpub' => self::SLIP0132_XPUB, 'networkId' => 'testnet'],
            'ypub on mainnet p2pkh' => ['xpub' => self::MAINNET_YPUB, 'networkId' => 'mainnet'],
            'zpub on mainnet p2pkh' => ['xpub' => self::MAINNET_ZPUB, 'networkId' => 'mainnet'],
            'upub on testnet p2pkh' => ['xpub' => self::TESTNET_UPUB, 'networkId' => 'testnet'],
        ];
    }

    #[DataProvider('crossIntentKeysProvider')]
    public function testRejectsCrossIntentExtendedPublicKeys(string $xpub, string $networkId): void
    {
        $service = DerivePublicAddress::default();
        $network = NetworkDefinitions::shipped()->get($networkId);

        $this->assertDeriveFails(
            FailureReason::INCOMPATIBLE_INTENT,
            static fn() => $service->derive($xpub, [0], $network, AddressPolicy::P2PKH),
        );

        // Also test synthetic vpub (045f1cf6) on testnet p2pkh.
        if ($networkId === 'testnet') {
            $syntheticVpub = $this->encodeRawExtendedKey(
                versionHex: '045f1cf6',
                depth: 0,
                parentFp: "\x00\x00\x00\x00",
                childNumber: 0,
                chainCode: str_repeat("\x11", 32),
                rawPubKeyBytes: $this->hexBin(self::COMPRESSED_G_HEX),
            );
            $this->assertDeriveFails(
                FailureReason::INCOMPATIBLE_INTENT,
                static fn() => $service->derive($syntheticVpub, [0], $network, AddressPolicy::P2PKH),
            );
        }
    }

    /**
     * @return array<string, array{path: mixed, expectedReason: FailureReason}>
     */
    public static function invalidPathsProvider(): array
    {
        return [
            'empty list' => ['path' => [], 'expectedReason' => FailureReason::PATH_BOUNDS],
            'sparse list' => ['path' => [1 => 0], 'expectedReason' => FailureReason::PATH_BOUNDS],
            'assoc array' => ['path' => ['a' => 0], 'expectedReason' => FailureReason::PATH_BOUNDS],
            'negative coordinate' => ['path' => [-1], 'expectedReason' => FailureReason::PATH_BOUNDS],
            'hardened coordinate' => ['path' => [2147483648], 'expectedReason' => FailureReason::PATH_BOUNDS],
            'string coordinate' => ['path' => ['0'], 'expectedReason' => FailureReason::PATH_BOUNDS],
            'float coordinate' => ['path' => [0.0], 'expectedReason' => FailureReason::PATH_BOUNDS],
            '256 coordinates' => ['path' => array_fill(0, 256, 0), 'expectedReason' => FailureReason::PATH_BOUNDS],
            'non-array null' => ['path' => null, 'expectedReason' => FailureReason::MALFORMED_INPUT],
            'non-array string' => ['path' => '0/0', 'expectedReason' => FailureReason::MALFORMED_INPUT],
            'non-array int' => ['path' => 0, 'expectedReason' => FailureReason::MALFORMED_INPUT],
        ];
    }

    #[DataProvider('invalidPathsProvider')]
    public function testPathBoundsAndShapeValidation(mixed $path, FailureReason $expectedReason): void
    {
        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get('mainnet');

        $this->assertDeriveFails(
            $expectedReason,
            static fn() => $service->derive(self::SLIP0132_XPUB, $path, $mainnet, AddressPolicy::P2PKH),
        );
    }

    public function testAcceptsExact255ElementPathFromDepthZeroRoot(): void
    {
        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get('mainnet');

        $result = $service->derive(
            self::BIP32_V1_ROOT_XPUB,
            array_fill(0, 255, 0),
            $mainnet,
            AddressPolicy::P2PKH,
        );

        self::assertCount(255, $result->relativePath);
        self::assertSame(1, preg_match('/\A1[1-9A-HJ-NP-Za-km-z]{25,34}\z/', $result->address));
    }

    public function testExtendedPublicKeyShapeValidation(): void
    {
        $service = DerivePublicAddress::default();
        $mainnet = NetworkDefinitions::shipped()->get('mainnet');

        foreach (['', ' ', "xpub\n", "xpub 123", str_repeat('1', 161), 123, null] as $badXpub) {
            $this->assertDeriveFails(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive($badXpub, [0], $mainnet, AddressPolicy::P2PKH),
            );
        }
    }

    /**
     * @return array<string, array{prefix: non-empty-string, versionHex: string, networkId: string}>
     */
    public static function privateExtendedKeysProvider(): array
    {
        return [
            'mainnet xprv' => ['prefix' => 'xprv', 'versionHex' => '0488ade4', 'networkId' => 'mainnet'],
            'mainnet yprv' => ['prefix' => 'yprv', 'versionHex' => '049d7878', 'networkId' => 'mainnet'],
            'mainnet zprv' => ['prefix' => 'zprv', 'versionHex' => '04b2430c', 'networkId' => 'mainnet'],
            'testnet tprv' => ['prefix' => 'tprv', 'versionHex' => '04358394', 'networkId' => 'testnet'],
            'testnet uprv' => ['prefix' => 'uprv', 'versionHex' => '044a4e28', 'networkId' => 'testnet'],
            'testnet vprv' => ['prefix' => 'vprv', 'versionHex' => '045f18bc', 'networkId' => 'testnet'],
        ];
    }

    /**
     * @param non-empty-string $prefix
     */
    #[DataProvider('privateExtendedKeysProvider')]
    public function testRejectsPrivateExtendedKeysWithUnsupportedVersion(
        string $prefix,
        string $versionHex,
        string $networkId,
    ): void {
        $service = DerivePublicAddress::default();
        $network = NetworkDefinitions::shipped()->get($networkId);

        $privatePayloadKey = $this->encodeRawExtendedKey(
            versionHex: $versionHex,
            depth: 0,
            parentFp: "\x00\x00\x00\x00",
            childNumber: 0,
            chainCode: str_repeat("\x11", 32),
            rawPubKeyBytes: "\x00" . str_repeat("\x22", 32),
        );
        self::assertStringStartsWith($prefix, $privatePayloadKey);

        $this->assertDeriveFails(
            FailureReason::UNSUPPORTED_VERSION,
            static fn() => $service->derive($privatePayloadKey, [0], $network, AddressPolicy::P2PKH),
        );

        // Even if the 33-byte key material is a valid compressed point, Stage 6 rejects private versions first.
        $privateVersionWithPubKey = $this->encodeRawExtendedKey(
            versionHex: $versionHex,
            depth: 0,
            parentFp: "\x00\x00\x00\x00",
            childNumber: 0,
            chainCode: str_repeat("\x11", 32),
            rawPubKeyBytes: $this->hexBin(self::COMPRESSED_G_HEX),
        );
        self::assertStringStartsWith($prefix, $privateVersionWithPubKey);

        $this->assertDeriveFails(
            FailureReason::UNSUPPORTED_VERSION,
            static fn() => $service->derive($privateVersionWithPubKey, [0], $network, AddressPolicy::P2PKH),
        );
    }

    public function testRejectsCorruptedBase58CheckChecksumsDirectlyThroughDerive(): void
    {
        $service = DerivePublicAddress::default();
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get('mainnet');
        $testnet = $networks->get('testnet');

        $flipBase58At = static fn(string $text, int $pos): string => substr($text, 0, $pos)
            . ($text[$pos] === '1' ? '2' : '1')
            . substr($text, $pos + 1);

        $corruptedMainnetLast = $flipBase58At(self::SLIP0132_XPUB, strlen(self::SLIP0132_XPUB) - 1);
        $corruptedMainnetMid = $flipBase58At(self::SLIP0132_XPUB, 40);
        $corruptedTestnetLast = $flipBase58At(self::TESTNET_TPUB, strlen(self::TESTNET_TPUB) - 1);
        $corruptedTestnetMid = $flipBase58At(self::TESTNET_TPUB, 40);

        foreach ([$corruptedMainnetLast, $corruptedMainnetMid] as $badMainnet) {
            $this->assertDeriveFails(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive($badMainnet, [0, 0], $mainnet, AddressPolicy::P2PKH),
            );
        }

        foreach ([$corruptedTestnetLast, $corruptedTestnetMid] as $badTestnet) {
            $this->assertDeriveFails(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive($badTestnet, [0, 0], $testnet, AddressPolicy::P2PKH),
            );
        }

        // Forbidden non-Base58 alphabet characters ('0', 'O', 'I', 'l') also reject with MALFORMED_INPUT.
        foreach (['0', 'O', 'I', 'l'] as $forbiddenChar) {
            $invalidAlphabet = substr(self::SLIP0132_XPUB, 0, 10) . $forbiddenChar . substr(self::SLIP0132_XPUB, 11);
            $this->assertDeriveFails(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive($invalidAlphabet, [0], $mainnet, AddressPolicy::P2PKH),
            );
        }
    }

    public function testNetworkDefinitionFromEntriesEquivalenceDetachmentAndRejection(): void
    {
        $shippedMainnet = NetworkDefinitions::shipped()->get('mainnet');
        $reorderedMainnet = NetworkDefinition::fromEntries([
            ['publicVersions', [
                ['04b24746', AddressPolicy::P2WPKH],
                ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
                ['0488b21e', AddressPolicy::P2PKH],
            ]],
            ['segwitHrp', 'bc'],
            ['p2shVersion', '05'],
            ['p2pkhVersion', '00'],
            ['identifier', 'mainnet'],
        ]);

        self::assertTrue($shippedMainnet->semanticallyEquals($reorderedMainnet));
        self::assertSame($shippedMainnet->publicVersionsHex(), $reorderedMainnet->publicVersionsHex());

        // Detached mutation safety on publicVersionsHex().
        $detached = $reorderedMainnet->publicVersionsHex();
        $detached[0][0] = 'ffffffff';
        self::assertSame('0488b21e', $reorderedMainnet->publicVersionsHex()[0][0]);

        // Equivalent NetworkDefinition derives identical address.
        $service = DerivePublicAddress::default();
        $res = $service->derive(self::SLIP0132_XPUB, [0, 0], $reorderedMainnet, AddressPolicy::P2PKH);
        self::assertSame('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', $res->address);

        // Signet data-only profile builds cleanly, then DerivePublicAddress rejects with UNSUPPORTED_INTENT.
        $signet = $this->buildSignetProfile();
        self::assertSame('signet', $signet->identifier);
        $this->assertDeriveFails(
            FailureReason::UNSUPPORTED_INTENT,
            static fn() => $service->derive(self::TESTNET_TPUB, [0, 0], $signet, AddressPolicy::P2PKH),
        );

        // Invalid fromEntries cases yield INVALID_DEFINITION + sanitized SetupDiagnostic.
        $invalidEntrySets = [
            'not a list' => ['identifier' => 'mainnet'],
            'missing field' => [
                ['identifier', 'regtest'],
                ['p2pkhVersion', '6f'],
                ['p2shVersion', 'c4'],
                ['segwitHrp', 'bcrt'],
            ],
            'duplicate field' => [
                ['identifier', 'regtest'],
                ['identifier', 'regtest'],
                ['p2pkhVersion', '6f'],
                ['p2shVersion', 'c4'],
                ['segwitHrp', 'bcrt'],
                ['publicVersions', [
                    ['043587cf', AddressPolicy::P2PKH],
                    ['044a5262', AddressPolicy::P2SH_P2WPKH],
                    ['045f1cf6', AddressPolicy::P2WPKH],
                ]],
            ],
            'extra unknown field' => [
                ['identifier', 'regtest'],
                ['extra', 'nope'],
                ['p2pkhVersion', '6f'],
                ['p2shVersion', 'c4'],
                ['segwitHrp', 'bcrt'],
                ['publicVersions', [
                    ['043587cf', AddressPolicy::P2PKH],
                    ['044a5262', AddressPolicy::P2SH_P2WPKH],
                    ['045f1cf6', AddressPolicy::P2WPKH],
                ]],
            ],
            'uppercase hex' => [
                ['identifier', 'regtest'],
                ['p2pkhVersion', '6F'],
                ['p2shVersion', 'c4'],
                ['segwitHrp', 'bcrt'],
                ['publicVersions', [
                    ['043587cf', AddressPolicy::P2PKH],
                    ['044a5262', AddressPolicy::P2SH_P2WPKH],
                    ['045f1cf6', AddressPolicy::P2WPKH],
                ]],
            ],
            'uppercase HRP' => [
                ['identifier', 'regtest'],
                ['p2pkhVersion', '6f'],
                ['p2shVersion', 'c4'],
                ['segwitHrp', 'BCRT'],
                ['publicVersions', [
                    ['043587cf', AddressPolicy::P2PKH],
                    ['044a5262', AddressPolicy::P2SH_P2WPKH],
                    ['045f1cf6', AddressPolicy::P2WPKH],
                ]],
            ],
            'duplicate policy in publicVersions' => [
                ['identifier', 'regtest'],
                ['p2pkhVersion', '6f'],
                ['p2shVersion', 'c4'],
                ['segwitHrp', 'bcrt'],
                ['publicVersions', [
                    ['043587cf', AddressPolicy::P2PKH],
                    ['044a5262', AddressPolicy::P2PKH],
                    ['045f1cf6', AddressPolicy::P2WPKH],
                ]],
            ],
        ];

        foreach ($invalidEntrySets as $label => $entries) {
            try {
                NetworkDefinition::fromEntries($entries);
                self::fail("Expected INVALID_DEFINITION for case: {$label}");
            } catch (PrimitivesException $e) {
                self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason, $label);
                self::assertNotNull($e->setupDiagnostic, $label);
                self::assertSame('entries', $e->setupDiagnostic->field, $label);
            }
        }
    }

    private function buildSignetProfile(): NetworkDefinition
    {
        return NetworkDefinition::fromEntries([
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
    }

    private function encodeRawExtendedKey(
        string $versionHex,
        int $depth,
        string $parentFp,
        int $childNumber,
        string $chainCode,
        string $rawPubKeyBytes,
    ): string {
        $payload = $this->hexBin($versionHex)
            . chr($depth)
            . $parentFp
            . pack('N', $childNumber)
            . $chainCode
            . $rawPubKeyBytes;

        return (new GmpBase58CheckAdapter())->encode($payload);
    }

    private function encodeUnboundedBase58Check(string $payload): string
    {
        $alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
        $checksum = substr(hash('sha256', hash('sha256', $payload, true), true), 0, 4);
        $raw = $payload . $checksum;
        $num = gmp_import($raw, 1, GMP_MSW_FIRST | GMP_BIG_ENDIAN);
        $encoded = '';
        while (gmp_cmp($num, 0) > 0) {
            $qr = gmp_div_qr($num, 58);
            $q = $qr[0] ?? null;
            $rem = $qr[1] ?? null;
            self::assertInstanceOf(\GMP::class, $q);
            self::assertInstanceOf(\GMP::class, $rem);
            $num = $q;
            $encoded = $alphabet[gmp_intval($rem)] . $encoded;
        }

        return $encoded;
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
    private function assertDeriveFails(FailureReason $expectedReason, \Closure $fn): void
    {
        try {
            $fn();
            self::fail("Expected PrimitivesException({$expectedReason->value}).");
        } catch (PrimitivesException $e) {
            self::assertSame($expectedReason, $e->reason);
            self::assertSame($expectedReason->value, $e->getMessage());
            self::assertSame(0, $e->getCode());
            self::assertNull($e->getPrevious());
        }
    }
}
