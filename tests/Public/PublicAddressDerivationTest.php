<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Public;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\BitcoinProviders;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Tests\Support\GmpBase58CheckAdapter;
use PayCryptoMe\Primitives\Tests\Support\SpyBase58Check;
use PayCryptoMe\Primitives\Tests\Support\SpyHmacSha512;
use PayCryptoMe\Primitives\Tests\Support\SpyRipemd160;
use PayCryptoMe\Primitives\Tests\Support\SpySecp256k1;
use PayCryptoMe\Primitives\Tests\Support\SpySegwitV0Encoder;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PublicAddressDerivationTest extends TestCase
{
    private const string SLIP0132_XPUB = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
    private const string BIP32_V1_ROOT_XPUB = 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8';
    private const string BIP32_V1_M0H1_XPUB = 'xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ';
    private const string TESTNET_TPUB = 'tpubDDfL2NTwFPJYae4hLev6qSEJNWB7of1mJreoK32H1t96fLTbDXho74vzuSG56div6cLQHkNjiDpmz5AX1xYsRQeAmLHTjGkS16psNfh4WCC';
    private const string COMPRESSED_G_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    private const string SECP256K1_N_MINUS_1_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140';
    private const string SECP256K1_N_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';

    /**
     * @return array<string, array{xpub: string, path: non-empty-list<int>, network: BitcoinNetwork, expectedAddress: string}>
     */
    public static function normativeVectorsProvider(): array
    {
        return [
            'slip0132 mainnet [0, 0]' => [
                'xpub' => self::SLIP0132_XPUB,
                'path' => [0, 0],
                'network' => BitcoinNetwork::MAINNET,
                'expectedAddress' => '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA',
            ],
            'bip32 v1 root [0, 0]' => [
                'xpub' => self::BIP32_V1_ROOT_XPUB,
                'path' => [0, 0],
                'network' => BitcoinNetwork::MAINNET,
                'expectedAddress' => '12CL4K2eVqj7hQTix7dM7CVHCkpP17Pry3',
            ],
            'bip32 v1 root [0, 1]' => [
                'xpub' => self::BIP32_V1_ROOT_XPUB,
                'path' => [0, 1],
                'network' => BitcoinNetwork::MAINNET,
                'expectedAddress' => '13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw',
            ],
            'bip32 v1 m/0H/1 [0]' => [
                'xpub' => self::BIP32_V1_M0H1_XPUB,
                'path' => [0],
                'network' => BitcoinNetwork::MAINNET,
                'expectedAddress' => '1J5rebbkQaunJTUoNVREDbeB49DqMNFFXk',
            ],
            'testnet tpub [0, 0]' => [
                'xpub' => self::TESTNET_TPUB,
                'path' => [0, 0],
                'network' => BitcoinNetwork::TESTNET,
                'expectedAddress' => 'mgiHMN7dJsANUWwLfgbiw7hc4kR5xMjPhw',
            ],
        ];
    }

    /**
     * @param non-empty-list<int> $path
     */
    #[DataProvider('normativeVectorsProvider')]
    public function testDerivesNormativeP2pkhVectors(
        string $xpub,
        array $path,
        BitcoinNetwork $network,
        string $expectedAddress,
    ): void {
        $service = DerivePublicAddress::default();
        $networkDefinition = NetworkDefinitions::shipped()->get($network);

        foreach ([$network, $networkDefinition] as $networkArg) {
            $result = $service->derive($xpub, $path, $networkArg, AddressPolicy::P2PKH);

            self::assertSame($expectedAddress, $result->address);
            self::assertSame($network->value, $result->networkId);
            self::assertSame(AddressPolicy::P2PKH, $result->policy);
            self::assertSame($path, $result->relativePath);
        }
    }

    public function testDerivesDeepPathMaxNonHardenedIndexAndRepeatsDeterministically(): void
    {
        $service = DerivePublicAddress::default();

        $deepFirst = $service->derive(self::SLIP0132_XPUB, [0, 1, 2], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
        $deepSecond = $service->derive(self::SLIP0132_XPUB, [0, 1, 2], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);

        self::assertSame($deepFirst->address, $deepSecond->address);
        self::assertSame([0, 1, 2], $deepFirst->relativePath);
        self::assertSame(1, preg_match('/\A1[1-9A-HJ-NP-Za-km-z]{25,34}\z/', $deepFirst->address));

        $maxCoordFirst = $service->derive(self::SLIP0132_XPUB, [2147483647], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
        $maxCoordSecond = $service->derive(self::SLIP0132_XPUB, [2147483647], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);

        self::assertSame($maxCoordFirst->address, $maxCoordSecond->address);
        self::assertSame([2147483647], $maxCoordFirst->relativePath);
        self::assertSame(1, preg_match('/\A1[1-9A-HJ-NP-Za-km-z]{25,34}\z/', $maxCoordFirst->address));
        self::assertNotSame($deepFirst->address, $maxCoordFirst->address);
    }

    public function testPreservesLeadingZeroBytesInP2pkhAddress(): void
    {
        $zeroHash160 = new SpyRipemd160(static fn(): string => str_repeat("\x00", 20));
        $providers = BitcoinProviders::default()->withRipemd160($zeroHash160);
        $service = DerivePublicAddress::withProviders($providers);

        $result = $service->derive(self::SLIP0132_XPUB, [0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);

        self::assertSame('1111111111111111111114oLvT2', $result->address);
    }

    /**
     * @return array<string, array{network: BitcoinNetwork, policy: AddressPolicy}>
     */
    public static function unsupportedM06RoutesProvider(): array
    {
        return [
            'mainnet p2sh-p2wpkh' => ['network' => BitcoinNetwork::MAINNET, 'policy' => AddressPolicy::P2SH_P2WPKH],
            'mainnet p2wpkh' => ['network' => BitcoinNetwork::MAINNET, 'policy' => AddressPolicy::P2WPKH],
            'testnet p2sh-p2wpkh' => ['network' => BitcoinNetwork::TESTNET, 'policy' => AddressPolicy::P2SH_P2WPKH],
            'testnet p2wpkh' => ['network' => BitcoinNetwork::TESTNET, 'policy' => AddressPolicy::P2WPKH],
        ];
    }

    #[DataProvider('unsupportedM06RoutesProvider')]
    public function testRejectsAllNonP2pkhM06RoutesBeforeBase58Decode(
        BitcoinNetwork $network,
        AddressPolicy $policy,
    ): void {
        $base58Spy = new SpyBase58Check();
        $service = DerivePublicAddress::withProviders(
            BitcoinProviders::default()->withBase58Check($base58Spy),
        );
        $networkDefinition = NetworkDefinitions::shipped()->get($network);

        foreach ([$network, $networkDefinition] as $networkArg) {
            try {
                $service->derive('!garbage-non-base58-0OIl!', [0], $networkArg, $policy);
                self::fail('Expected PrimitivesException for inactive M06 route.');
            } catch (PrimitivesException $e) {
                self::assertSame(FailureReason::UNSUPPORTED_INTENT, $e->reason);
                self::assertSame(0, $base58Spy->decodeCalls);
                self::assertSame(0, $base58Spy->encodeCalls);
            }
        }
    }

    public function testM06RejectsNonNullSegwitV0KeyHashEncoderWithInvalidDefinition(): void
    {
        $segwitSpy = new SpySegwitV0Encoder();
        $providers = BitcoinProviders::default()->withSegwitV0KeyHashEncoder($segwitSpy);

        try {
            DerivePublicAddress::withProviders($providers);
            self::fail('Expected PrimitivesException(INVALID_DEFINITION) when SegwitV0KeyHashEncoder is bound in M06.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_DEFINITION, $e->reason);
            self::assertNotNull($e->setupDiagnostic);
            self::assertSame(0, $segwitSpy->calls);
        }

        $clearedProviders = $providers->withSegwitV0KeyHashEncoder(null);
        self::assertNull($clearedProviders->segwitV0KeyHashEncoder());

        $service = DerivePublicAddress::withProviders($clearedProviders);
        $result = $service->derive(self::SLIP0132_XPUB, [0, 0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);

        self::assertSame('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', $result->address);
        self::assertSame('mainnet', $result->networkId);
        self::assertSame(AddressPolicy::P2PKH, $result->policy);
        self::assertSame([0, 0], $result->relativePath);
        self::assertSame(0, $segwitSpy->calls);
    }

    public function testRealAdapterSwapWithGmpBase58AndSpiedSimplitoSingleCallPerStep(): void
    {
        $defaults = BitcoinProviders::default();
        $eccSpy = new SpySecp256k1(inner: $defaults->secp256k1());
        $providers = $defaults
            ->withBase58Check(new GmpBase58CheckAdapter())
            ->withSecp256k1($eccSpy);
        $service = DerivePublicAddress::withProviders($providers);

        $mainnetResult = $service->derive(
            self::SLIP0132_XPUB,
            [0, 0],
            BitcoinNetwork::MAINNET,
            AddressPolicy::P2PKH,
        );
        $testnetResult = $service->derive(
            self::TESTNET_TPUB,
            [0, 0],
            BitcoinNetwork::TESTNET,
            AddressPolicy::P2PKH,
        );

        self::assertSame('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', $mainnetResult->address);
        self::assertSame('mgiHMN7dJsANUWwLfgbiw7hc4kR5xMjPhw', $testnetResult->address);
        self::assertSame(2, $eccSpy->admitCalls);
        self::assertSame(4, $eccSpy->addScalarCalls);

        // Prove zero silent fallback when Simplito path faults.
        $failingEcc = new SpySecp256k1(
            inner: $defaults->secp256k1(),
            addScalarHandler: static function (): PointAdditionOutcome {
                throw new \RuntimeException('simulated ecc failure');
            },
        );
        $failingService = DerivePublicAddress::withProviders(
            $defaults->withSecp256k1($failingEcc),
        );

        try {
            $failingService->derive(self::SLIP0132_XPUB, [0, 0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
            self::fail('Expected PROVIDER_FAILURE when secp256k1 addScalar faults.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::PROVIDER_FAILURE, $e->reason);
            self::assertSame(1, $failingEcc->admitCalls);
            self::assertSame(1, $failingEcc->addScalarCalls);
        }
    }

    public function testZeroTweakRetainsPointAndUpdatesChainCode(): void
    {
        $zeroTweak = str_repeat("\x00", 32);
        $updatedChainCode = str_repeat("\xab", 32);
        $defaults = BitcoinProviders::default();
        $realHmac = $defaults->hmacSha512();

        $hmacSpy = new SpyHmacSha512(
            static function (string $key, string $data, int $callIndex) use ($zeroTweak, $updatedChainCode, $realHmac): string {
                if ($callIndex === 1) {
                    return $zeroTweak . $updatedChainCode;
                }

                return $realHmac->mac($key, $data);
            },
        );

        $service = DerivePublicAddress::withProviders(
            $defaults->withHmacSha512($hmacSpy),
        );

        $xpubWithG = $this->encodeSyntheticExtendedKey(
            versionHex: '0488b21e',
            depth: 1,
            parentFp: "\x11\x22\x33\x44",
            childNumber: 0,
            chainCode: str_repeat("\x01", 32),
            compressedPublicKeyHex: self::COMPRESSED_G_HEX,
        );
        $expectedStartAtRetainedPoint = $this->encodeSyntheticExtendedKey(
            versionHex: '0488b21e',
            depth: 2,
            parentFp: "\x11\x22\x33\x44",
            childNumber: 0,
            chainCode: $updatedChainCode,
            compressedPublicKeyHex: self::COMPRESSED_G_HEX,
        );

        $derivedThroughZeroTweak = $service->derive($xpubWithG, [0, 5], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
        $derivedDirect = DerivePublicAddress::default()->derive(
            $expectedStartAtRetainedPoint,
            [5],
            BitcoinNetwork::MAINNET,
            AddressPolicy::P2PKH,
        );

        self::assertSame($derivedDirect->address, $derivedThroughZeroTweak->address);
        self::assertSame(2, $hmacSpy->calls);
    }

    /**
     * @return array<string, array{failAtStep: int}>
     */
    public static function stepPositionsProvider(): array
    {
        return [
            'first step' => ['failAtStep' => 1],
            'middle step' => ['failAtStep' => 2],
            'last step' => ['failAtStep' => 3],
        ];
    }

    #[DataProvider('stepPositionsProvider')]
    public function testTweakAtOrAboveGroupOrderThrowsInvalidChildWithoutAdvancing(int $failAtStep): void
    {
        $nBytes = hex2bin(self::SECP256K1_N_HEX);
        self::assertIsString($nBytes);
        $defaults = BitcoinProviders::default();
        $realHmac = $defaults->hmacSha512();

        $hmacSpy = new SpyHmacSha512(
            static function (string $key, string $data, int $callIndex) use ($failAtStep, $nBytes, $realHmac): string {
                if ($callIndex === $failAtStep) {
                    return $nBytes . str_repeat("\x55", 32);
                }

                return $realHmac->mac($key, $data);
            },
        );
        $eccSpy = new SpySecp256k1(inner: $defaults->secp256k1());

        $service = DerivePublicAddress::withProviders(
            $defaults
                ->withHmacSha512($hmacSpy)
                ->withSecp256k1($eccSpy),
        );

        try {
            $service->derive(self::SLIP0132_XPUB, [0, 1, 2], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
            self::fail('Expected PrimitivesException(INVALID_CHILD) when I_L >= n.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_CHILD, $e->reason);
            self::assertSame($failAtStep, $hmacSpy->calls);
            self::assertSame($failAtStep - 1, $eccSpy->addScalarCalls);
        }
    }

    #[DataProvider('stepPositionsProvider')]
    public function testConfirmedInfinityThrowsInvalidChildWithoutAdvancing(int $failAtStep): void
    {
        $defaults = BitcoinProviders::default();
        $realEcc = $defaults->secp256k1();
        $eccSpy = new SpySecp256k1(
            inner: $realEcc,
            addScalarHandler: static function (string $pub, string $tweak, int $callIndex) use ($failAtStep, $realEcc): PointAdditionOutcome {
                if ($callIndex === $failAtStep) {
                    return PointAdditionOutcome::infinity();
                }

                return $realEcc->addScalar($pub, $tweak);
            },
        );
        $hmacSpy = new SpyHmacSha512();

        $service = DerivePublicAddress::withProviders(
            $defaults
                ->withHmacSha512($hmacSpy)
                ->withSecp256k1($eccSpy),
        );

        try {
            $service->derive(self::SLIP0132_XPUB, [0, 1, 2], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
            self::fail('Expected PrimitivesException(INVALID_CHILD) on point at infinity.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_CHILD, $e->reason);
            self::assertSame($failAtStep, $eccSpy->addScalarCalls);
            self::assertSame($failAtStep, $hmacSpy->calls);
        }
    }

    public function testRealMathematicalInfinityGPlusNMinus1ThrowsInvalidChild(): void
    {
        $nMinus1 = hex2bin(self::SECP256K1_N_MINUS_1_HEX);
        self::assertIsString($nMinus1);

        $hmacSpy = new SpyHmacSha512(
            static fn(): string => $nMinus1 . str_repeat("\x11", 32),
        );
        $service = DerivePublicAddress::withProviders(
            BitcoinProviders::default()->withHmacSha512($hmacSpy),
        );

        $xpubWithG = $this->encodeSyntheticExtendedKey(
            versionHex: '0488b21e',
            depth: 0,
            parentFp: "\x00\x00\x00\x00",
            childNumber: 0,
            chainCode: str_repeat("\x22", 32),
            compressedPublicKeyHex: self::COMPRESSED_G_HEX,
        );

        try {
            $service->derive($xpubWithG, [0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
            self::fail('Expected INVALID_CHILD for G + (n - 1)*G = infinity.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::INVALID_CHILD, $e->reason);
            self::assertSame(1, $hmacSpy->calls);
        }
    }

    public function testDepthExhaustionEnforcesRemainingDepthBeforeHmac(): void
    {
        $hmacSpy = new SpyHmacSha512();
        $service = DerivePublicAddress::withProviders(
            BitcoinProviders::default()->withHmacSha512($hmacSpy),
        );

        $depth254Key = $this->encodeSyntheticExtendedKey(
            versionHex: '0488b21e',
            depth: 254,
            parentFp: "\x01\x02\x03\x04",
            childNumber: 7,
            chainCode: str_repeat("\x33", 32),
            compressedPublicKeyHex: self::COMPRESSED_G_HEX,
        );
        $depth255Key = $this->encodeSyntheticExtendedKey(
            versionHex: '0488b21e',
            depth: 255,
            parentFp: "\x01\x02\x03\x04",
            childNumber: 7,
            chainCode: str_repeat("\x33", 32),
            compressedPublicKeyHex: self::COMPRESSED_G_HEX,
        );

        $ok = $service->derive($depth254Key, [0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
        self::assertSame(1, preg_match('/\A1[1-9A-HJ-NP-Za-km-z]{25,34}\z/', $ok->address));
        self::assertSame(1, $hmacSpy->calls);

        try {
            $service->derive($depth254Key, [0, 0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
            self::fail('Expected PATH_BOUNDS for depth 254 + 2 steps.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::PATH_BOUNDS, $e->reason);
            self::assertSame(1, $hmacSpy->calls);
        }

        try {
            $service->derive($depth255Key, [0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);
            self::fail('Expected PATH_BOUNDS for depth 255 + 1 step.');
        } catch (PrimitivesException $e) {
            self::assertSame(FailureReason::PATH_BOUNDS, $e->reason);
            self::assertSame(1, $hmacSpy->calls);
        }
    }

    public function testAcceptsImportedKeyWithHardenedHistoricalChildNumber(): void
    {
        $service = DerivePublicAddress::default();

        $hardenedAncestorKey = $this->encodeSyntheticExtendedKey(
            versionHex: '0488b21e',
            depth: 1,
            parentFp: "\xaa\xbb\xcc\xdd",
            childNumber: 0x80000000,
            chainCode: str_repeat("\x44", 32),
            compressedPublicKeyHex: self::COMPRESSED_G_HEX,
        );

        $result = $service->derive($hardenedAncestorKey, [0], BitcoinNetwork::MAINNET, AddressPolicy::P2PKH);

        self::assertSame('mainnet', $result->networkId);
        self::assertSame(AddressPolicy::P2PKH, $result->policy);
        self::assertSame([0], $result->relativePath);
        self::assertSame(1, preg_match('/\A1[1-9A-HJ-NP-Za-km-z]{25,34}\z/', $result->address));
    }

    private function encodeSyntheticExtendedKey(
        string $versionHex,
        int $depth,
        string $parentFp,
        int $childNumber,
        string $chainCode,
        string $compressedPublicKeyHex,
    ): string {
        $version = hex2bin($versionHex);
        $pubKey = hex2bin($compressedPublicKeyHex);
        self::assertIsString($version);
        self::assertIsString($pubKey);

        $payload = $version
            . chr($depth)
            . $parentFp
            . pack('N', $childNumber)
            . $chainCode
            . $pubKey;

        return (new GmpBase58CheckAdapter())->encode($payload);
    }
}
