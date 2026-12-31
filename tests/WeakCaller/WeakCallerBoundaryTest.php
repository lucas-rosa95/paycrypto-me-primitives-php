<?php

declare(strict_types=0);

namespace PayCryptoMe\Primitives\Tests\WeakCaller;

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinition;
use PayCryptoMe\Primitives\Bitcoin\Address\NetworkDefinitions;
use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Failure\SetupDiagnostic;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeHmacSha512;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeRipemd160;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeSha256;
use PayCryptoMe\Primitives\Internal\Adapter\Simplito\SimplitoSecp256k1Adapter;
use PayCryptoMe\Primitives\Internal\Adapter\Tuupola\TuupolaBase58CheckAdapter;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PHPUnit\Framework\TestCase;

final class WeakCallerBoundaryTest extends TestCase
{
    private const string SLIP0132_XPUB = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
    private const string COMPRESSED_G_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';

    public function testWeakCallerModeIsActiveLocallyWhileLibraryRejectsCoercion(): void
    {
        // Prove this test file actually executes under declare(strict_types=0).
        $weakInt = static fn(int $n): int => $n;
        self::assertSame(2, $weakInt('2'));

        $service = DerivePublicAddress::default();
        $networks = NetworkDefinitions::shipped();
        $mainnet = $networks->get('mainnet');

        $stringable = static fn(string $value): \Stringable => new class ($value) implements \Stringable {
            public function __construct(private readonly string $value) {}

            public function __toString(): string
            {
                return $this->value;
            }
        };

        // DerivePublicAddress::derive() rejects scalar & Stringable coercion on every argument.
        foreach ([123, true, false, $stringable(self::SLIP0132_XPUB)] as $badXpub) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive($badXpub, [0], $mainnet, AddressPolicy::P2PKH),
            );
        }

        foreach (['0', 123, true, false, $stringable('0')] as $badPathScalar) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive(self::SLIP0132_XPUB, $badPathScalar, $mainnet, AddressPolicy::P2PKH),
            );
        }

        foreach ([['0'], [true], [false], [1.0], [$stringable('0')]] as $badPathElement) {
            $this->assertPrimitivesReason(
                FailureReason::PATH_BOUNDS,
                static fn() => $service->derive(self::SLIP0132_XPUB, $badPathElement, $mainnet, AddressPolicy::P2PKH),
            );
        }

        foreach (['mainnet', 123, true, false, $stringable('mainnet')] as $badNet) {
            try {
                $service->derive(self::SLIP0132_XPUB, [0], $badNet, AddressPolicy::P2PKH);
                self::fail('Expected \TypeError for non-NetworkDefinition.');
            } catch (\TypeError $e) {
                self::assertStringNotContainsString(self::SLIP0132_XPUB, $e->getTraceAsString());
            }
        }

        foreach ([123, true, false, $stringable(AddressPolicy::P2PKH)] as $badPolicy) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->derive(self::SLIP0132_XPUB, [0], $mainnet, $badPolicy),
            );
        }

        // DerivePublicAddress::inspectRoute().
        foreach (['mainnet', 123, $stringable('mainnet')] as $badNet) {
            try {
                $service->inspectRoute($badNet, AddressPolicy::P2PKH);
                self::fail('Expected \TypeError for inspectRoute non-NetworkDefinition.');
            } catch (\TypeError $e) {
                self::assertStringContainsString('NetworkDefinition', $e->getMessage());
            }
        }
        foreach ([123, true, false, $stringable(AddressPolicy::P2PKH)] as $badPolicy) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $service->inspectRoute($mainnet, $badPolicy),
            );
        }

        // NetworkDefinition::fromEntries() and lookups.
        foreach ([123, 'entries', true, $stringable('entries')] as $badEntries) {
            $this->assertPrimitivesReason(
                FailureReason::INVALID_DEFINITION,
                static fn() => NetworkDefinition::fromEntries($badEntries),
            );
        }

        $coercibleEntries = [
            [['identifier', $stringable('regtest')], ['p2pkhVersion', '6f'], ['p2shVersion', 'c4'], ['segwitHrp', 'bcrt'], ['publicVersions', [['043587cf', AddressPolicy::P2PKH], ['044a5262', AddressPolicy::P2SH_P2WPKH], ['045f1cf6', AddressPolicy::P2WPKH]]]],
            [['identifier', 'regtest'], ['p2pkhVersion', 0], ['p2shVersion', 'c4'], ['segwitHrp', 'bcrt'], ['publicVersions', [['043587cf', AddressPolicy::P2PKH], ['044a5262', AddressPolicy::P2SH_P2WPKH], ['045f1cf6', AddressPolicy::P2WPKH]]]],
            [['identifier', 'regtest'], ['p2pkhVersion', '6f'], ['p2shVersion', 'c4'], ['segwitHrp', 123], ['publicVersions', [['043587cf', AddressPolicy::P2PKH], ['044a5262', AddressPolicy::P2SH_P2WPKH], ['045f1cf6', AddressPolicy::P2WPKH]]]],
            [['identifier', 'regtest'], ['p2pkhVersion', '6f'], ['p2shVersion', 'c4'], ['segwitHrp', 'bcrt'], ['publicVersions', [['043587cf', $stringable(AddressPolicy::P2PKH)], ['044a5262', AddressPolicy::P2SH_P2WPKH], ['045f1cf6', AddressPolicy::P2WPKH]]]],
        ];
        foreach ($coercibleEntries as $entries) {
            $this->assertPrimitivesReason(
                FailureReason::INVALID_DEFINITION,
                static fn() => NetworkDefinition::fromEntries($entries),
            );
        }

        foreach ([123, true, false, $stringable(AddressPolicy::P2PKH)] as $badPol) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $mainnet->publicVersionBytesForPolicy($badPol),
            );
        }

        foreach ([1234, true, false, $stringable("\x04\x88\xb2\x1e")] as $badVer) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $mainnet->policyForPublicVersionBytes($badVer),
            );
        }

        foreach ([123, true, false, $stringable('mainnet')] as $badId) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $networks->get($badId),
            );
        }

        // SetupDiagnostic::create().
        $diag = SetupDiagnostic::create(
            code: $stringable('custom-code'),
            compositionId: 123,
            field: $stringable('entries'),
            entryIndex: '2',
            duplicateEntryIndex: true,
            stepOrdinal: 3.0,
            occurrencePath: [$stringable('seg')],
            bindingSetId: $stringable('set1'),
            rootCompositionId: 99,
        );
        self::assertSame('invalid-definition', $diag->code);
        self::assertNull($diag->compositionId);
        self::assertNull($diag->field);
        self::assertNull($diag->entryIndex);
        self::assertNull($diag->duplicateEntryIndex);
        self::assertNull($diag->stepOrdinal);
        self::assertNull($diag->occurrencePath);
        self::assertNull($diag->bindingSetId);
        self::assertNull($diag->rootCompositionId);

        // PointAdditionOutcome::finite() & all runtime/vendor adapters.
        $g = hex2bin(self::COMPRESSED_G_HEX);
        $zero32 = str_repeat("\x00", 32);
        $sha = new PhpRuntimeSha256();
        $ripe = new PhpRuntimeRipemd160();
        $hmac = new PhpRuntimeHmacSha512();
        $ecc = new SimplitoSecp256k1Adapter();
        $b58 = new TuupolaBase58CheckAdapter();

        foreach ([123, true, false, $stringable($g)] as $badPoint) {
            $this->assertPrimitivesReason(
                FailureReason::PROVIDER_FAILURE,
                static fn() => PointAdditionOutcome::finite($badPoint),
            );
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $ecc->admit($badPoint),
            );
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $ecc->addScalar($badPoint, $zero32),
            );
        }

        foreach ([123, true, false, $stringable($zero32)] as $badTweak) {
            $this->assertPrimitivesReason(
                FailureReason::MALFORMED_INPUT,
                static fn() => $ecc->addScalar($g, $badTweak),
            );
        }

        foreach ([123, true, false, $stringable('abc')] as $badBytes) {
            $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $sha->hash($badBytes));
            $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $ripe->hash($badBytes));
            $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $hmac->mac($badBytes, 'data'));
            $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $hmac->mac('key', $badBytes));
            $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $b58->decode($badBytes));
            $this->assertPrimitivesReason(FailureReason::MALFORMED_INPUT, static fn() => $b58->encode($badBytes));
        }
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
}
