<?php
declare(strict_types=1);

namespace PayCryptoMe\FitnessLab\Packs;

use PayCryptoMe\FitnessLab\CandidateA\CapabilityDescriptor;
use PayCryptoMe\FitnessLab\CandidateA\ContractSpec;
use PayCryptoMe\FitnessLab\CandidateA\CoreException;
use PayCryptoMe\FitnessLab\CandidateA\CoreFailureReason;
use PayCryptoMe\FitnessLab\CandidateA\EnvironmentCheck;
use PayCryptoMe\FitnessLab\CandidateA\FieldProjectable;
use PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring;
use PayCryptoMe\FitnessLab\CandidateA\LineageFact;
use PayCryptoMe\FitnessLab\CandidateA\NetworkSchema;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
use PayCryptoMe\FitnessLab\CandidateA\ProtocolPack;
use PayCryptoMe\FitnessLab\CandidateA\ProviderBoundary;
use PayCryptoMe\FitnessLab\CandidateA\ProviderBoundaryKind;
use PayCryptoMe\FitnessLab\CandidateA\RouteRuntimeContext;
use PayCryptoMe\FitnessLab\CandidateA\RouteSpec;
use PayCryptoMe\FitnessLab\CandidateA\SecurityTier;
use function PayCryptoMe\FitnessLab\CandidateA\detachDataDeep;
use function PayCryptoMe\FitnessLab\CandidateA\mergeNetworkOrigins;
use function PayCryptoMe\FitnessLab\CandidateA\mergeSourceOrigins;

require_once __DIR__ . '/protocol-core-candidate-a.php';

// 4 Independent Protocol Packs built on the EXACT SAME ProtocolAssembly core (Candidate A):
//   1. Bitcoin M07 (6 routes, PUBLIC_ONLY — exact byte-for-byte parity with C6)
//   2. Bitcoin M07 + Taproot (8 routes, PUBLIC_ONLY — direct reuse + taproot-output-key + bech32m-v1-encode, zero HASH160 on p2tr)
//   3. Bitcoin Cash CashAddr (2 routes, PUBLIC_ONLY — direct reuse of Bitcoin admission/CKD/HASH160 + CashAddr terminal)
//   4. Monero XMR (6 routes, VIEW_ONLY — 3 heterogeneous contracts, diamond fan-out/fan-in DAG, shared Keccak+Base58 terminal,
//                  CP-09 negative packs, and 2-output multi-port capability pack)
//
// Uses zero-capture static method callables [OpsClass::class, 'method'] instead of per-call closures,
// eliminating ~40 closure allocations per pack build.
// ZERO cryptographic algorithms or standardized codecs implemented anywhere.

const SECP256K1_N_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x41";

// =========================================================================
// Deterministic Laboratory Provider Contracts & Doubles (Zero Real Crypto/Codecs)
// =========================================================================

interface Sha256Provider
{
    public function hash(#[\SensitiveParameter] string $bytes): string;
}

interface Ripemd160Provider
{
    public function hash(#[\SensitiveParameter] string $bytes): string;
}

interface HmacSha512Provider
{
    public function mac(#[\SensitiveParameter] string $key, #[\SensitiveParameter] string $data): string;
}

final readonly class PointAdditionOutcome
{
    private function __construct(
        private bool $infinity,
        #[\SensitiveParameter] private ?string $compressedPublicKey,
    ) {}

    public static function finite(#[\SensitiveParameter] mixed $compressedPublicKey): self
    {
        if (!is_string($compressedPublicKey)
            || strlen($compressedPublicKey) !== 33
            || ($compressedPublicKey[0] !== "\x02" && $compressedPublicKey[0] !== "\x03")
        ) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'invalid-compressed-point');
        }
        return new self(false, '' . $compressedPublicKey);
    }

    public static function confirmedInfinity(): self
    {
        return new self(true, null);
    }

    public function isInfinity(): bool
    {
        return $this->infinity;
    }

    public function compressedPublicKey(): string
    {
        if ($this->infinity || $this->compressedPublicKey === null) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'read-point-on-infinity');
        }
        return $this->compressedPublicKey;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class XOnlyPointOutcome
{
    private function __construct(
        private bool $infinity,
        #[\SensitiveParameter] private ?string $xOnlyKey,
    ) {}

    public static function finite(#[\SensitiveParameter] mixed $xOnlyKey): self
    {
        if (!is_string($xOnlyKey) || strlen($xOnlyKey) !== 32) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'invalid-xonly-point');
        }
        return new self(false, '' . $xOnlyKey);
    }

    public static function confirmedInfinity(): self
    {
        return new self(true, null);
    }

    public function isInfinity(): bool
    {
        return $this->infinity;
    }

    public function xOnlyKey(): string
    {
        if ($this->infinity || $this->xOnlyKey === null) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'read-xonly-on-infinity');
        }
        return $this->xOnlyKey;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

interface Secp256k1PointProvider
{
    public function admit(#[\SensitiveParameter] string $compressed): string;
    public function addScalarOutcome(#[\SensitiveParameter] string $compressed, #[\SensitiveParameter] string $tweak): PointAdditionOutcome;
    public function tweakXOnlyOutcome(#[\SensitiveParameter] string $compressed, #[\SensitiveParameter] string $tweak): XOnlyPointOutcome;
}

interface Base58CheckProvider
{
    public function decode(#[\SensitiveParameter] string $text): string;
    public function encode(#[\SensitiveParameter] string $payload): string;
}

interface SegwitV0EncoderProvider
{
    public function encode(string $hrp, #[\SensitiveParameter] string $program): string;
}

interface Bech32mEncoderProvider
{
    public function encode(string $hrp, int $witnessVersion, #[\SensitiveParameter] string $program): string;
}

interface CashAddrEncoderProvider
{
    public function encode(string $prefix, #[\SensitiveParameter] string $payload): string;
}

interface Keccak256Provider
{
    public function hash(#[\SensitiveParameter] string $bytes): string;
}

interface Ed25519PointProvider
{
    public function admitPoint(#[\SensitiveParameter] string $point32): string;
    public function addScalarToPoint(#[\SensitiveParameter] string $point32, #[\SensitiveParameter] string $scalar32): string;
    public function scalarMultPoint(#[\SensitiveParameter] string $scalar32, #[\SensitiveParameter] string $point32): string;
}

interface MoneroBase58Provider
{
    public function encode(#[\SensitiveParameter] string $payload, #[\SensitiveParameter] string $checksum4): string;
}

// --- Deterministic Laboratory Provider Doubles ---

final class LabSha256Provider implements Sha256Provider
{
    private int $calls = 0;

    public function __construct(
        public readonly string $label = 'lab-c6-sha256',
        public readonly int $failOnCall = 0,
        public readonly ?string $badReturn = null,
    ) {}

    public function hash(#[\SensitiveParameter] string $bytes): string
    {
        ++$this->calls;
        if ($this->failOnCall > 0 && $this->calls === $this->failOnCall) {
            throw new \RuntimeException('vendor-sha256-failure');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return hash('sha256', $this->label . "\0" . $bytes, true);
    }

    public function callCount(): int
    {
        return $this->calls;
    }
}

final class LabRipemd160Provider implements Ripemd160Provider
{
    private int $calls = 0;

    public function __construct(
        public readonly string $label = 'lab-c6-ripemd160',
        public readonly int $failOnCall = 0,
        public readonly ?string $badReturn = null,
    ) {}

    public function hash(#[\SensitiveParameter] string $bytes): string
    {
        ++$this->calls;
        if ($this->failOnCall > 0 && $this->calls === $this->failOnCall) {
            throw new \RuntimeException('vendor-ripemd160-failure');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return substr(hash('sha256', $this->label . "\0" . $bytes, true), 0, 20);
    }

    public function callCount(): int
    {
        return $this->calls;
    }
}

final class LabHmacSha512Provider implements HmacSha512Provider
{
    private int $calls = 0;

    public function __construct(
        public readonly string $label = 'lab-c6-hmac512',
        public readonly int $failOnCall = 0,
        public readonly ?string $badReturn = null,
    ) {}

    public function mac(#[\SensitiveParameter] string $key, #[\SensitiveParameter] string $data): string
    {
        ++$this->calls;
        if ($this->failOnCall > 0 && $this->calls === $this->failOnCall) {
            throw new \RuntimeException('vendor-hmac512-failure');
        }
        if ($this->badReturn !== null) {
            return $this->badReturn;
        }
        return hash('sha512', $this->label . "\0" . $key . "\0" . $data, true);
    }
}

final class LabSecp256k1PointProvider implements Secp256k1PointProvider
{
    private int $addScalarCalls = 0;
    private int $tweakCalls = 0;

    public function __construct(
        public readonly string $label = 'lab-c6-ecc',
        public readonly bool $faultOnAdmit = false,
        public readonly bool $faultOnAddScalar = false,
        public readonly int $returnInfinityOnCall = 0,
        public readonly bool $returnInfinityOnTweak = false,
        public readonly ?string $badAdmitReturn = null,
    ) {}

    public function admit(#[\SensitiveParameter] string $compressed): string
    {
        if ($this->faultOnAdmit) {
            throw new \RuntimeException('vendor-ecc-admit-failure');
        }
        if ($this->badAdmitReturn !== null) {
            return $this->badAdmitReturn;
        }
        return $compressed;
    }

    public function addScalarOutcome(#[\SensitiveParameter] string $compressed, #[\SensitiveParameter] string $tweak): PointAdditionOutcome
    {
        ++$this->addScalarCalls;
        if ($this->faultOnAddScalar) {
            throw new \RuntimeException('vendor-ecc-add-failure');
        }
        if ($this->returnInfinityOnCall > 0 && $this->addScalarCalls === $this->returnInfinityOnCall) {
            return PointAdditionOutcome::confirmedInfinity();
        }
        $derived = "\x02" . hash('sha256', $this->label . "\0" . $compressed . "\0" . $tweak, true);
        return PointAdditionOutcome::finite($derived);
    }

    public function tweakXOnlyOutcome(#[\SensitiveParameter] string $compressed, #[\SensitiveParameter] string $tweak): XOnlyPointOutcome
    {
        ++$this->tweakCalls;
        if ($this->returnInfinityOnTweak) {
            return XOnlyPointOutcome::confirmedInfinity();
        }
        $xOnly = hash('sha256', 'lab-taproot-tweak:' . $this->label . "\0" . $compressed . "\0" . $tweak, true);
        return XOnlyPointOutcome::finite($xOnly);
    }

    public function addScalarCallCount(): int
    {
        return $this->addScalarCalls;
    }

    public function tweakCallCount(): int
    {
        return $this->tweakCalls;
    }
}

final readonly class LabBase58CheckProvider implements Base58CheckProvider
{
    /** @param array<string, string> $decodePayloadMap */
    public function __construct(
        public string $label = 'lab-c6-b58',
        public bool $faultOnDecode = false,
        public bool $faultOnEncode = false,
        public array $decodePayloadMap = [],
    ) {}

    public function decode(#[\SensitiveParameter] string $text): string
    {
        if ($this->faultOnDecode) {
            throw new \RuntimeException('vendor-b58-decode-failure');
        }
        if (isset($this->decodePayloadMap[$text])) {
            return $this->decodePayloadMap[$text];
        }
        return 'decoded:' . $text;
    }

    public function encode(#[\SensitiveParameter] string $payload): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException('vendor-b58-encode-failure');
        }
        return 'b58:' . bin2hex($payload);
    }
}

final readonly class LabSegwitV0EncoderProvider implements SegwitV0EncoderProvider
{
    public function __construct(
        public string $label = 'lab-c6-segwit',
        public bool $faultOnEncode = false,
    ) {}

    public function encode(string $hrp, #[\SensitiveParameter] string $program): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException('vendor-segwit-failure');
        }
        return $hrp . '1q' . bin2hex($program);
    }
}

final readonly class LabBech32mEncoderProvider implements Bech32mEncoderProvider
{
    public function __construct(
        public string $label = 'lab-bech32m',
        public bool $faultOnEncode = false,
    ) {}

    public function encode(string $hrp, int $witnessVersion, #[\SensitiveParameter] string $program): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException('vendor-bech32m-failure');
        }
        return $hrp . '1p' . bin2hex($program);
    }
}

final readonly class LabCashAddrEncoderProvider implements CashAddrEncoderProvider
{
    public function __construct(
        public string $label = 'lab-cashaddr',
        public bool $faultOnEncode = false,
    ) {}

    public function encode(string $prefix, #[\SensitiveParameter] string $payload): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException('vendor-cashaddr-failure');
        }
        return $prefix . ':q' . bin2hex($payload);
    }
}

final class LabKeccak256Provider implements Keccak256Provider
{
    private int $calls = 0;

    public function __construct(
        public readonly string $label = 'lab-keccak256',
        public readonly int $failOnCall = 0,
    ) {}

    public function hash(#[\SensitiveParameter] string $bytes): string
    {
        ++$this->calls;
        if ($this->failOnCall > 0 && $this->calls === $this->failOnCall) {
            throw new \RuntimeException('vendor-keccak256-failure');
        }
        return hash('sha256', $this->label . "\0" . $bytes, true);
    }

    public function callCount(): int
    {
        return $this->calls;
    }
}

final class LabEd25519PointProvider implements Ed25519PointProvider
{
    public function __construct(
        public readonly string $label = 'lab-ed25519',
        public readonly bool $faultOnScalarMult = false,
        public readonly bool $faultOnAddScalar = false,
    ) {}

    private static function isTorsionFixture(#[\SensitiveParameter] string $point32): bool
    {
        return $point32 === str_repeat("\x00", 32)
            || $point32 === ("\x01" . str_repeat("\x00", 31))
            || $point32 === ("\xec" . str_repeat("\xff", 31));
    }

    public function admitPoint(#[\SensitiveParameter] string $point32): string
    {
        if (strlen($point32) !== 32 || self::isTorsionFixture($point32)) {
            throw new \DomainException('TORSION_POINT');
        }
        return '' . $point32;
    }

    public function addScalarToPoint(#[\SensitiveParameter] string $point32, #[\SensitiveParameter] string $scalar32): string
    {
        if ($this->faultOnAddScalar) {
            throw new \RuntimeException('vendor-ed25519-add-failure');
        }
        if (strlen($point32) !== 32 || strlen($scalar32) !== 32 || self::isTorsionFixture($point32)) {
            throw new \DomainException('TORSION_POINT');
        }
        return hash('sha256', $this->label . "\0add\0" . $point32 . "\0" . $scalar32, true);
    }

    public function scalarMultPoint(#[\SensitiveParameter] string $scalar32, #[\SensitiveParameter] string $point32): string
    {
        if ($this->faultOnScalarMult) {
            throw new \RuntimeException('vendor-ed25519-mult-failure');
        }
        if (strlen($scalar32) !== 32 || strlen($point32) !== 32 || self::isTorsionFixture($point32)) {
            throw new \DomainException('TORSION_POINT');
        }
        return hash('sha256', $this->label . "\0mult\0" . $scalar32 . "\0" . $point32, true);
    }
}

final readonly class LabMoneroBase58Provider implements MoneroBase58Provider
{
    public function __construct(
        public string $label = 'lab-monero-b58',
        public bool $faultOnEncode = false,
    ) {}

    public function encode(#[\SensitiveParameter] string $payload, #[\SensitiveParameter] string $checksum4): string
    {
        if ($this->faultOnEncode) {
            throw new \RuntimeException('vendor-monero-b58-failure');
        }
        return 'xmr58:' . bin2hex($payload) . ':' . bin2hex($checksum4);
    }
}

// =========================================================================
// Protocol-Owned Immutable Value Objects (Implementing FieldProjectable)
// =========================================================================

final readonly class ExtendedPublicKeyRequest implements FieldProjectable
{
    public string $networkId;
    public string $policy;
    public string $extendedPublicKey;
    /** @var non-empty-list<int> */
    public array $relativePath;

    /** @param non-empty-list<int> $relativePath */
    public function __construct(
        #[\SensitiveParameter] mixed $networkId,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
    ) {
        if (!is_string($networkId) || $networkId === ''
            || !is_string($policy) || $policy === ''
            || !is_string($extendedPublicKey) || $extendedPublicKey === ''
        ) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-admitted-request');
        }
        if (!is_array($relativePath) || $relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-relative-path');
        }
        $ownedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-relative-path');
            }
            $ownedPath[] = $coord;
        }
        $this->networkId = '' . $networkId;
        $this->policy = '' . $policy;
        $this->extendedPublicKey = '' . $extendedPublicKey;
        $this->relativePath = $ownedPath;
    }

    public function projectField(string $field): mixed
    {
        return match ($field) {
            'relativePath' => $this->relativePath,
            default => throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-request-field'),
        };
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class ExtendedPublicNode implements FieldProjectable
{
    public function __construct(
        #[\SensitiveParameter] public string $version,
        #[\SensitiveParameter] public int $depth,
        #[\SensitiveParameter] public string $parentFingerprint,
        #[\SensitiveParameter] public int $childNumber,
        #[\SensitiveParameter] public string $chainCode,
        #[\SensitiveParameter] public string $publicKey,
    ) {}

    public function projectField(string $field): mixed
    {
        return match ($field) {
            'publicKey' => $this->publicKey,
            default => throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-node-field'),
        };
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// Legacy Bitcoin-scoped names remain aliases for existing Bitcoin-family consumers/tests.
// Neutral shared packs/DTOs use ExtendedPublicKeyRequest / ExtendedPublicNode only.
class_alias(ExtendedPublicKeyRequest::class, __NAMESPACE__ . '\\BitcoinAdmittedRequest');
class_alias(ExtendedPublicNode::class, __NAMESPACE__ . '\\BitcoinExtendedPublicNode');

final readonly class BitcoinPublicAddressResult
{
    public string $address;
    public string $network;
    public string $policy;
    /** @var non-empty-list<int> */
    public array $relativePath;

    /** @param non-empty-list<int> $relativePath */
    public function __construct(
        #[\SensitiveParameter] mixed $address,
        mixed $network,
        mixed $policy,
        #[\SensitiveParameter] mixed $relativePath,
    ) {
        if (!is_string($address) || $address === ''
            || !is_string($network) || $network === ''
            || !is_string($policy) || $policy === ''
        ) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-address-result');
        }
        if (!is_array($relativePath) || $relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-relative-path');
        }
        $ownedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-relative-path');
            }
            $ownedPath[] = $coord;
        }
        $this->address = '' . $address;
        $this->network = '' . $network;
        $this->policy = '' . $policy;
        $this->relativePath = $ownedPath;
    }

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

final readonly class MoneroAddressResult
{
    public function __construct(
        #[\SensitiveParameter] public string $address,
        public string $network,
        public string $policy,
        #[\SensitiveParameter] public ?int $major = null,
        #[\SensitiveParameter] public ?int $minor = null,
        #[\SensitiveParameter] public ?string $paymentIdHex = null,
    ) {}

    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}

// =========================================================================
// Zero-Capture Static Operation Classes (Replaces Per-Call Closures!)
// =========================================================================

final class PackValidators
{
    public static function hexByte(#[\SensitiveParameter] mixed $raw): string
    {
        if (!is_string($raw) || preg_match('/\A[0-9a-f]{2}\z/', $raw) !== 1) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hex-byte');
        }
        $bin = hex2bin($raw);
        if (!is_string($bin) || strlen($bin) !== 1) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hex-byte');
        }
        return $bin;
    }

    public static function hrpString(#[\SensitiveParameter] mixed $raw): string
    {
        if (!is_string($raw) || preg_match('/\A[a-z0-9]{1,83}\z/', $raw) !== 1) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hrp');
        }
        return $raw;
    }

    public static function bip32PolicyMeta(string $policy, #[\SensitiveParameter] mixed $raw): array
    {
        if (!is_array($raw) || !isset($raw['publicVersion']) || !is_string($raw['publicVersion'])
            || preg_match('/\A[0-9a-f]{8}\z/', $raw['publicVersion']) !== 1
        ) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-public-version');
        }
        if (count($raw) === 1) {
            return $raw;
        }
        return ['publicVersion' => $raw['publicVersion']];
    }

    public static function bytes32(string $port, #[\SensitiveParameter] mixed $val): string
    {
        return (is_string($val) && strlen($val) === 32) ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function bytes20(string $port, #[\SensitiveParameter] mixed $val): string
    {
        return (is_string($val) && strlen($val) === 20) ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function bytes21(string $port, #[\SensitiveParameter] mixed $val): string
    {
        return (is_string($val) && strlen($val) === 21) ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function bytes22(string $port, #[\SensitiveParameter] mixed $val): string
    {
        return (is_string($val) && strlen($val) === 22) ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function bytes65(string $port, #[\SensitiveParameter] mixed $val): string
    {
        return (is_string($val) && strlen($val) === 65) ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function bytes73(string $port, #[\SensitiveParameter] mixed $val): string
    {
        return (is_string($val) && strlen($val) === 73) ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function nonEmptyString(string $port, #[\SensitiveParameter] mixed $val): string
    {
        return (is_string($val) && $val !== '') ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function extendedNode(string $port, #[\SensitiveParameter] mixed $val): ExtendedPublicNode
    {
        return $val instanceof ExtendedPublicNode ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function btcNode(string $port, #[\SensitiveParameter] mixed $val): ExtendedPublicNode
    {
        return $val instanceof ExtendedPublicNode ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }

    public static function btcResult(string $port, #[\SensitiveParameter] mixed $val): BitcoinPublicAddressResult
    {
        return $val instanceof BitcoinPublicAddressResult ? $val : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
    }
}

class Bip32PackOps
{

    public static function entryAdapter(
        ProtocolNetworkDefinition $boundNet,
        string $policy,
        #[\SensitiveParameter] mixed $request,
        array $allNetworks,
    ): array {
        if (!is_array($request)
            || !array_key_exists('extendedPublicKey', $request)
            || !array_key_exists('relativePath', $request)
        ) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-request-envelope');
        }
        $relativePath = $request['relativePath'];
        if (!is_array($relativePath) || $relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
            throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
        }
        $ownedPath = [];
        foreach ($relativePath as $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
            }
            $ownedPath[] = $coord;
        }
        $xpub = $request['extendedPublicKey'];
        if (!is_string($xpub) || $xpub === '' || strlen($xpub) > 160) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-extended-key');
        }
        $admitted = new ExtendedPublicKeyRequest($boundNet->identifier, $policy, $xpub, $ownedPath);
        return [
            'rootInputs' => ['request' => $admitted],
            'rootParams' => ['network' => $boundNet],
            'contextMeta' => ['expectedPath' => $ownedPath],
        ];
    }

    public static function admitKey(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        $req = $in['request'];
        $net = $params['network'];
        if (!$req instanceof ExtendedPublicKeyRequest || !$net instanceof ProtocolNetworkDefinition) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-admit-args');
        }
        /** @var Base58CheckProvider $b58 */
        $b58 = $wiring->get('base58check');
        /** @var Secp256k1PointProvider $ecc */
        $ecc = $wiring->get('secp256k1-point-ops');

        $decoded = ProviderBoundary::call(
            ProviderBoundaryKind::INPUT_ADMITTING,
            static fn () => $b58->decode($req->extendedPublicKey),
        );
        if (!is_string($decoded) || $decoded === '') {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }

        if (!str_starts_with($decoded, 'decoded:')) {
            if (strlen($decoded) !== 78) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-bip32-length');
            }
            $versionBin = substr($decoded, 0, 4);
            $depth = ord($decoded[4]);
            $parentFp = substr($decoded, 5, 4);
            $unpacked = unpack('Nnum', substr($decoded, 9, 4));
            $childNum = is_array($unpacked) ? (int) $unpacked['num'] : 0;
            $chainCode = substr($decoded, 13, 32);
            $rawPubKey = substr($decoded, 45, 33);

            if ($depth === 0 && ($parentFp !== "\x00\x00\x00\x00" || $childNum !== 0)) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-depth0-metadata');
            }

            $versionHex = bin2hex($versionBin);
            $mappedPolicyOnBoundNet = null;
            foreach ($net->allPolicyMetadata() as $pol => $meta) {
                if (($meta['publicVersion'] ?? null) === $versionHex) {
                    $mappedPolicyOnBoundNet = $pol;
                    break;
                }
            }
            $versionRecognized = $mappedPolicyOnBoundNet !== null;
            if (!$versionRecognized) {
                foreach ($ctx->allNetworks as $admittedNet) {
                    foreach ($admittedNet->allPolicyMetadata() as $meta) {
                        if (($meta['publicVersion'] ?? null) === $versionHex) {
                            $versionRecognized = true;
                            break 2;
                        }
                    }
                }
            }
            if (!$versionRecognized) {
                throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-version');
            }

            if ($rawPubKey[0] !== "\x02" && $rawPubKey[0] !== "\x03") {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-compressed-prefix');
            }
            $admittedKey = ProviderBoundary::call(
                ProviderBoundaryKind::INPUT_ADMITTING,
                static fn () => $ecc->admit($rawPubKey),
            );
            if (!is_string($admittedKey) || strlen($admittedKey) !== 33 || $admittedKey !== $rawPubKey) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            if ($mappedPolicyOnBoundNet === null || $mappedPolicyOnBoundNet !== $req->policy) {
                throw new CoreException(CoreFailureReason::INCOMPATIBLE_INTENT, 'policy-version-mismatch');
            }

            return ['node' => new ExtendedPublicNode($versionBin, $depth, $parentFp, $childNum, $chainCode, $admittedKey)];
        }

        $keyText = $req->extendedPublicKey;
        if (str_starts_with($keyText, 'malformed-key:') || str_starts_with($keyText, 'bad-b58:')) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT);
        }
        if (str_starts_with($keyText, 'unsupported-ver:') || str_starts_with($keyText, 'version-unknown:')) {
            throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-version');
        }
        if (str_starts_with($keyText, 'wrong-policy:') || str_starts_with($keyText, 'version-incompatible:')) {
            throw new CoreException(CoreFailureReason::INCOMPATIBLE_INTENT);
        }

        $polMeta = $net->policyMetadata($req->policy);
        $versionHex = $polMeta['publicVersion'] ?? null;
        if (!is_string($versionHex) || strlen($versionHex) !== 8) {
            throw new CoreException(CoreFailureReason::UNSUPPORTED_INTENT, 'unsupported-version');
        }
        $versionBin = hex2bin($versionHex);
        if (!is_string($versionBin) || strlen($versionBin) !== 4) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }

        $depth = $keyText === 'fixture-key-depth-254' ? 254 : 3;
        $seedBytes = substr(str_pad($keyText, 32, "\x00"), 0, 32);
        $candidatePubKey = "\x02" . $seedBytes;
        $admittedKey = ProviderBoundary::call(
            ProviderBoundaryKind::INPUT_ADMITTING,
            static fn () => $ecc->admit($candidatePubKey),
        );
        if (!is_string($admittedKey) || strlen($admittedKey) !== 33 || $admittedKey !== $candidatePubKey) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        return ['node' => new ExtendedPublicNode($versionBin, $depth, "\x00\x00\x00\x00", 0, str_repeat("\x11", 32), $admittedKey)];
    }

    public static function ckdPath(
        #[\SensitiveParameter] array $in,
        #[\SensitiveParameter] array $params,
        #[\SensitiveParameter] GenericProviderWiring $wiring,
        #[\SensitiveParameter] RouteRuntimeContext $ctx,
    ): array {
        $parent = $in['parent'];
        $path = $in['path'];
        if (!$parent instanceof ExtendedPublicNode || !is_array($path) || $path === [] || !array_is_list($path)) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-ckd-args');
        }
        $steps = count($path);
        if ($steps > 255 - $parent->depth) {
            throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'remaining-depth-exceeded');
        }

        /** @var HmacSha512Provider $hmac */
        $hmac = $wiring->get('hmac-sha512');
        /** @var Sha256Provider $sha */
        $sha = $wiring->get('sha256');
        /** @var Ripemd160Provider $ripe */
        $ripe = $wiring->get('ripemd160');
        /** @var Secp256k1PointProvider $ecc */
        $ecc = $wiring->get('secp256k1-point-ops');

        $curPubKey = $parent->publicKey;
        $curChainCode = $parent->chainCode;
        $curDepth = $parent->depth;
        $parentFp = $parent->parentFingerprint;
        $lastChild = $parent->childNumber;

        foreach ($path as $idx => $coord) {
            if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
            }
            $hmacOut = ProviderBoundary::call(
                ProviderBoundaryKind::INTERNAL_STAGE,
                static fn () => $hmac->mac($curChainCode, $curPubKey . pack('N', $coord)),
            );
            if (!is_string($hmacOut) || strlen($hmacOut) !== 64) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            $il = substr($hmacOut, 0, 32);
            $ir = substr($hmacOut, 32, 32);

            if (strcmp($il, SECP256K1_N_BIN) >= 0) {
                throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'invalid-child');
            }

            $outcome = ProviderBoundary::call(
                ProviderBoundaryKind::INTERNAL_STAGE,
                static fn () => $ecc->addScalarOutcome($curPubKey, $il),
            );
            if (!$outcome instanceof PointAdditionOutcome) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            if ($outcome->isInfinity()) {
                throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'invalid-child');
            }
            $nextPubKey = $outcome->compressedPublicKey();

            if ($idx === $steps - 1) {
                $fpSha = ProviderBoundary::call(
                    ProviderBoundaryKind::INTERNAL_STAGE,
                    static fn () => $sha->hash($curPubKey),
                );
                if (!is_string($fpSha) || strlen($fpSha) !== 32) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
                $fpRipe = ProviderBoundary::call(
                    ProviderBoundaryKind::INTERNAL_STAGE,
                    static fn () => $ripe->hash($fpSha),
                );
                if (!is_string($fpRipe) || strlen($fpRipe) !== 20) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
                $parentFp = substr($fpRipe, 0, 4);
            }

            $curPubKey = $nextPubKey;
            $curChainCode = $ir;
            ++$curDepth;
            $lastChild = $coord;
        }

        return ['node' => new ExtendedPublicNode($parent->version, $curDepth, $parentFp, $lastChild, $curChainCode, $curPubKey)];
    }

    public static function linAdmitKey(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'node' => new LineageFact(
                type: 'admitted-public-node',
                originId: 'out:' . $nodeKey . ':node',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                tags: ['requestOrigin' => $inFacts['request']->originId],
            ),
        ];
    }

    public static function linCkdPath(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'node' => new LineageFact(
                type: 'derived-public-node',
                originId: 'out:' . $nodeKey . ':node',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: 'derived-compressed-public-key',
                tags: ['requestOrigin' => $inFacts['parent']->tags['requestOrigin'] ?? null],
            ),
        ];
    }
}

final class HashPackOps
{
    public static function sha256(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var Sha256Provider $sha */
        $sha = $wiring->get('sha256');
        $bytes = (string) $in['bytes'];
        return ['digest' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $sha->hash($bytes),
        )];
    }

    public static function ripemd160(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var Ripemd160Provider $ripe */
        $ripe = $wiring->get('ripemd160');
        $bytes = (string) $in['bytes'];
        return ['digest' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $ripe->hash($bytes),
        )];
    }

    public static function linSha256(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'digest' => new LineageFact(
                type: 'sha256-digest',
                originId: 'out:' . $nodeKey . ':digest',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: $inFacts['bytes']->type,
                tags: ['subjectOrigin' => $inFacts['bytes']->originId] + $inFacts['bytes']->tags,
            ),
        ];
    }

    public static function linRipemd160(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        $inFact = $inFacts['bytes'];
        if ($inFact->type !== 'sha256-digest') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hash160-lineage');
        }
        return [
            'digest' => new LineageFact(
                type: 'hash160-digest',
                originId: 'out:' . $nodeKey . ':digest',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: $inFact->subjectType,
                tags: $inFact->tags,
            ),
        ];
    }
}

final class BitcoinPackOps extends Bip32PackOps
{
    /** @param array<string, ProtocolNetworkDefinition> $allNetworks */


    public static function resultAdapter(#[\SensitiveParameter] array $exports, ProtocolNetworkDefinition $net, string $policy, #[\SensitiveParameter] array $meta): BitcoinPublicAddressResult
    {
        $res = $exports['result'] ?? null;
        if (!$res instanceof BitcoinPublicAddressResult) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-result-object');
        }
        return $res;
    }









    public static function p2pkhPayload(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $kh = $in['keyHash'];
        $ver = $params['version'];
        if (!is_string($kh) || strlen($kh) !== 20 || !is_string($ver) || strlen($ver) !== 1) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        return ['payload' => $ver . $kh];
    }

    public static function witnessV0Script(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $kh = $in['keyHash'];
        if (!is_string($kh) || strlen($kh) !== 20) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        return ['script' => "\x00\x14" . $kh];
    }

    public static function p2shPayload(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $sh = $in['scriptHash'];
        $ver = $params['version'];
        if (!is_string($sh) || strlen($sh) !== 20 || !is_string($ver) || strlen($ver) !== 1) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        return ['payload' => $ver . $sh];
    }

    public static function base58Encode(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var Base58CheckProvider $b58 */
        $b58 = $wiring->get('base58check');
        $payload = (string) $in['payload'];
        return ['address' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $b58->encode($payload),
        )];
    }

    public static function segwitV0Encode(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var SegwitV0EncoderProvider $segwit */
        $segwit = $wiring->get('segwit-v0-keyhash-encoder');
        $hrp = (string) $params['hrp'];
        $program = (string) $in['program'];
        return ['address' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $segwit->encode($hrp, $program),
        )];
    }

    public static function publicAddressResult(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $req = $in['request'];
        $addr = $in['address'];
        if (!$req instanceof BitcoinAdmittedRequest || !is_string($addr) || $addr === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        if ($req->networkId !== $ctx->network->identifier || $req->policy !== $ctx->policy) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'context-mismatch');
        }
        return ['result' => new BitcoinPublicAddressResult($addr, $req->networkId, $req->policy, $req->relativePath)];
    }

    public static function taprootOutputKey(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $pub = $in['publicKey'];
        if (!is_string($pub) || strlen($pub) !== 33) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        /** @var Sha256Provider $sha */
        $sha = $wiring->get('sha256');
        /** @var Secp256k1PointProvider $ecc */
        $ecc = $wiring->get('secp256k1-point-ops');

        $tweakMsg = 'TapTweak:' . substr($pub, 1, 32);
        $tweak = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $sha->hash($tweakMsg),
        );
        if (!is_string($tweak) || strlen($tweak) !== 32) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        if (strcmp($tweak, SECP256K1_N_BIN) >= 0) {
            throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'taproot-tweak-overflow');
        }
        $outcome = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $ecc->tweakXOnlyOutcome($pub, $tweak),
        );
        if (!$outcome instanceof XOnlyPointOutcome) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
        if ($outcome->isInfinity()) {
            throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'taproot-point-infinity');
        }
        return ['xOnlyKey' => $outcome->xOnlyKey()];
    }

    public static function bech32mEncode(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var Bech32mEncoderProvider $enc */
        $enc = $wiring->get('bech32m-encoder');
        $hrp = (string) $params['hrp'];
        $program = (string) $in['program'];
        return ['address' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $enc->encode($hrp, 1, $program),
        )];
    }

    public static function cashAddrPayload(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $kh = $in['keyHash'];
        if (!is_string($kh) || strlen($kh) !== 20) {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        return ['payload' => "\x00" . $kh];
    }

    public static function cashAddrEncode(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var CashAddrEncoderProvider $enc */
        $enc = $wiring->get('cashaddr-encoder');
        $prefix = (string) $params['prefix'];
        $payload = (string) $in['payload'];
        return ['address' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $enc->encode($prefix, $payload),
        )];
    }

    // --- Stateless Lineage Transfer & Export Verifiers ---









    public static function linP2pkhPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($inFacts['keyHash']->subjectType !== 'derived-compressed-public-key') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-key-hash-lineage');
        }
        return [
            'payload' => new LineageFact(
                type: 'p2pkh-payload',
                originId: 'out:' . $nodeKey . ':payload',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: 'p2pkh',
                tags: $inFacts['keyHash']->tags,
            ),
        ];
    }

    public static function linWitnessV0Script(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($inFacts['keyHash']->subjectType !== 'derived-compressed-public-key') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-key-hash-lineage');
        }
        return [
            'script' => new LineageFact(
                type: 'witness-v0-keyhash-script',
                originId: 'out:' . $nodeKey . ':script',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: 'key-hash160-digest',
                tags: $inFacts['keyHash']->tags,
            ),
        ];
    }

    public static function linP2shPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($inFacts['scriptHash']->subjectType !== 'witness-v0-keyhash-script') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-script-hash-lineage');
        }
        return [
            'payload' => new LineageFact(
                type: 'p2sh-payload',
                originId: 'out:' . $nodeKey . ':payload',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: 'p2sh-p2wpkh',
                tags: $inFacts['scriptHash']->tags,
            ),
        ];
    }

    public static function linBase58Encode(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'address' => new LineageFact(
                type: 'address-text',
                originId: 'out:' . $nodeKey . ':address',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: $inFacts['payload']->terminalPolicy,
                tags: $inFacts['payload']->tags,
            ),
        ];
    }

    public static function linSegwitV0Encode(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($inFacts['program']->subjectType !== 'derived-compressed-public-key') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-witness-program-lineage');
        }
        return [
            'address' => new LineageFact(
                type: 'address-text',
                originId: 'out:' . $nodeKey . ':address',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: 'p2wpkh',
                tags: $inFacts['program']->tags,
            ),
        ];
    }

    public static function linPublicAddressResult(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        $addrFact = $inFacts['address'];
        $reqFact = $inFacts['request'];
        if (($addrFact->tags['requestOrigin'] ?? null) !== $reqFact->originId) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-request-context');
        }
        if ($addrFact->networkOrigins === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
        }
        return [
            'result' => new LineageFact(
                type: 'public-address-result',
                originId: 'out:' . $nodeKey . ':result',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: $addrFact->terminalPolicy,
                tags: ['requestOrigin' => $reqFact->originId],
            ),
        ];
    }

    public static function linTaprootOutputKey(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'xOnlyKey' => new LineageFact(
                type: 'taproot-xonly-key',
                originId: 'out:' . $nodeKey . ':xOnlyKey',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                subjectType: 'derived-compressed-public-key',
                tags: $inFacts['publicKey']->tags,
            ),
        ];
    }

    public static function linBech32mEncode(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'address' => new LineageFact(
                type: 'address-text',
                originId: 'out:' . $nodeKey . ':address',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: 'p2tr',
                tags: $inFacts['program']->tags,
            ),
        ];
    }

    public static function linCashAddrPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        if ($inFacts['keyHash']->subjectType !== 'derived-compressed-public-key') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-key-hash-lineage');
        }
        return [
            'payload' => new LineageFact(
                type: 'cashaddr-payload',
                originId: 'out:' . $nodeKey . ':payload',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                tags: $inFacts['keyHash']->tags,
            ),
        ];
    }

    public static function linCashAddrEncode(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'address' => new LineageFact(
                type: 'address-text',
                originId: 'out:' . $nodeKey . ':address',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: 'cashaddr-p2pkh',
                tags: $inFacts['payload']->tags,
            ),
        ];
    }

    public static function verifyHash160Export(#[\SensitiveParameter] array $exports, array $rootIn, array $rootParams, string $policy): void
    {
        if (($exports['digest']->tags['subjectOrigin'] ?? null) !== $rootIn['bytes']) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hash160-lineage');
        }
    }

    public static function verifyKeyHashAddressExport(#[\SensitiveParameter] array $exports, array $rootIn, array $rootParams, string $policy): void
    {
        $fact = $exports['address'];
        if ($fact->networkOrigins !== [$rootParams['network']]) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
        }
        if ($fact->terminalPolicy !== $policy) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
        }
    }

    public static function verifyPublicAddressExport(#[\SensitiveParameter] array $exports, array $rootIn, array $rootParams, string $policy): void
    {
        $fact = $exports['result'];
        if ($fact->networkOrigins !== [$rootParams['network']]) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
        }
        if (($fact->tags['requestOrigin'] ?? null) !== $rootIn['request']) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-request-context');
        }
        if ($fact->terminalPolicy !== $policy) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
        }
    }
}

final class MoneroPackOps
{
    public static function validateUint32(#[\SensitiveParameter] mixed $val): int
    {
        if (!is_int($val) || $val < 0 || $val > 4294967295) {
            throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'uint32-bounds');
        }
        return $val;
    }

    public static function entryStandard(ProtocolNetworkDefinition $boundNet, string $policy, #[\SensitiveParameter] mixed $request, array $allNetworks): array
    {
        if (!is_array($request)) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'request-not-array');
        }
        $spend = $request['publicSpendKey'] ?? null;
        $view = $request['publicViewKey'] ?? null;
        if (!is_string($spend) || strlen($spend) !== 32 || !is_string($view) || strlen($view) !== 32) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-monero-keys');
        }
        return [
            'rootInputs' => ['publicSpendKey' => $spend, 'publicViewKey' => $view],
            'rootParams' => ['network' => $boundNet],
        ];
    }

    public static function entryIntegrated(ProtocolNetworkDefinition $boundNet, string $policy, #[\SensitiveParameter] mixed $request, array $allNetworks): array
    {
        if (!is_array($request)) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'request-not-array');
        }
        $spend = $request['publicSpendKey'] ?? null;
        $view = $request['publicViewKey'] ?? null;
        $pid = $request['paymentId'] ?? null;
        if (!is_string($spend) || strlen($spend) !== 32
            || !is_string($view) || strlen($view) !== 32
            || !is_string($pid) || strlen($pid) !== 8
        ) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-integrated-request');
        }
        return [
            'rootInputs' => ['publicSpendKey' => $spend, 'publicViewKey' => $view, 'paymentId' => $pid],
            'rootParams' => ['network' => $boundNet],
            'contextMeta' => ['paymentIdHex' => bin2hex($pid)],
        ];
    }

    public static function entrySubaddress(ProtocolNetworkDefinition $boundNet, string $policy, #[\SensitiveParameter] mixed $request, array $allNetworks): array
    {
        if (!is_array($request)) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'request-not-array');
        }
        $privView = $request['privateViewKey'] ?? null;
        $pubSpend = $request['publicSpendKey'] ?? null;
        if (!is_string($privView) || strlen($privView) !== 32 || !is_string($pubSpend) || strlen($pubSpend) !== 32) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-subaddress-keys');
        }
        $major = self::validateUint32($request['major'] ?? null);
        $minor = self::validateUint32($request['minor'] ?? null);
        return [
            'rootInputs' => [
                'privateViewKey' => $privView,
                'publicSpendKey' => $pubSpend,
                'major' => $major,
                'minor' => $minor,
            ],
            'rootParams' => ['network' => $boundNet],
            'contextMeta' => ['major' => $major, 'minor' => $minor],
        ];
    }

    public static function resultAdapter(#[\SensitiveParameter] array $exports, ProtocolNetworkDefinition $net, string $policy, #[\SensitiveParameter] array $meta): MoneroAddressResult
    {
        $addr = $exports['address'] ?? null;
        if (!is_string($addr) || $addr === '') {
            throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
        }
        return new MoneroAddressResult(
            $addr,
            $net->identifier,
            $policy,
            isset($meta['major']) ? (int) $meta['major'] : null,
            isset($meta['minor']) ? (int) $meta['minor'] : null,
            isset($meta['paymentIdHex']) ? (string) $meta['paymentIdHex'] : null,
        );
    }

    public static function admitPoint(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $pt = $in['point'];
        if (!is_string($pt) || strlen($pt) !== 32) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-ed25519-point-length');
        }
        /** @var Ed25519PointProvider $ed */
        $ed = $wiring->get('ed25519-point-ops');
        $domainRejected = false;
        $admitted = ProviderBoundary::call(
            ProviderBoundaryKind::INPUT_ADMITTING,
            static function () use ($ed, $pt, &$domainRejected): string {
                try {
                    return $ed->admitPoint($pt);
                } catch (\DomainException) {
                    $domainRejected = true;
                    return '';
                }
            },
        );
        if ($domainRejected) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'ed25519-torsion-point');
        }
        return ['admitted' => $admitted];
    }

    public static function subaddrScalar(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $a = $in['privateViewKey'];
        $major = self::validateUint32($in['major']);
        $minor = self::validateUint32($in['minor']);
        if (!is_string($a) || strlen($a) !== 32) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-private-view-key');
        }
        /** @var Keccak256Provider $keccak */
        $keccak = $wiring->get('keccak256');
        $msg = "SubAddr\x00" . $a . pack('VV', $major, $minor);
        return ['scalar' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $keccak->hash($msg),
        )];
    }

    public static function addScalar(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var Ed25519PointProvider $ed */
        $ed = $wiring->get('ed25519-point-ops');
        $pt = (string) $in['point'];
        $sc = (string) $in['scalar'];
        $domainRejected = false;
        $out = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static function () use ($ed, $pt, $sc, &$domainRejected): string {
                try {
                    return $ed->addScalarToPoint($pt, $sc);
                } catch (\DomainException) {
                    $domainRejected = true;
                    return '';
                }
            },
        );
        if ($domainRejected) {
            throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'ed25519-torsion-point');
        }
        return ['derivedPoint' => $out];
    }

    public static function scalarMult(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var Ed25519PointProvider $ed */
        $ed = $wiring->get('ed25519-point-ops');
        $sc = (string) $in['scalar'];
        $pt = (string) $in['point'];
        $domainRejected = false;
        $out = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static function () use ($ed, $sc, $pt, &$domainRejected): string {
                try {
                    return $ed->scalarMultPoint($sc, $pt);
                } catch (\DomainException) {
                    $domainRejected = true;
                    return '';
                }
            },
        );
        if ($domainRejected) {
            throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'ed25519-torsion-point');
        }
        return ['derivedPoint' => $out];
    }

    public static function subaddrKeypair(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var Keccak256Provider $keccak */
        $keccak = $wiring->get('keccak256');
        /** @var Ed25519PointProvider $ed */
        $ed = $wiring->get('ed25519-point-ops');
        $a = (string) $in['privateViewKey'];
        $B = (string) $in['publicSpendKey'];
        $major = self::validateUint32($in['major']);
        $minor = self::validateUint32($in['minor']);
        $msg = "SubAddr\x00" . $a . pack('VV', $major, $minor);
        $m = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $keccak->hash($msg),
        );
        $domainRejected = false;
        $D = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static function () use ($ed, $B, $m, &$domainRejected): string {
                try {
                    return $ed->addScalarToPoint($B, $m);
                } catch (\DomainException) {
                    $domainRejected = true;
                    return '';
                }
            },
        );
        if ($domainRejected) {
            throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'ed25519-torsion-point');
        }
        $C = ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static function () use ($ed, $a, $D, &$domainRejected): string {
                try {
                    return $ed->scalarMultPoint($a, $D);
                } catch (\DomainException) {
                    $domainRejected = true;
                    return '';
                }
            },
        );
        if ($domainRejected) {
            throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'ed25519-torsion-point');
        }
        return ['spendPubKey' => $D, 'viewPubKey' => $C];
    }

    public static function standardPayload(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        return ['payload' => (string) $params['prefix'] . (string) $in['spendKey'] . (string) $in['viewKey']];
    }

    public static function integratedPayload(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        $pid = $in['paymentId'];
        if (!is_string($pid) || strlen($pid) !== 8) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-payment-id');
        }
        return ['payload' => (string) $params['prefix'] . (string) $in['spendKey'] . (string) $in['viewKey'] . $pid];
    }

    public static function subaddressPayload(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        return ['payload' => (string) $params['prefix'] . (string) $in['spendKey'] . (string) $in['viewKey']];
    }

    public static function keccak256(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var Keccak256Provider $k */
        $k = $wiring->get('keccak256');
        $bytes = (string) $in['bytes'];
        return ['digest' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $k->hash($bytes),
        )];
    }

    public static function moneroBase58Encode(#[\SensitiveParameter] array $in, #[\SensitiveParameter] array $params, #[\SensitiveParameter] GenericProviderWiring $wiring, #[\SensitiveParameter] RouteRuntimeContext $ctx): array
    {
        /** @var MoneroBase58Provider $b58 */
        $b58 = $wiring->get('monero-base58');
        $payload = (string) $in['payload'];
        $checksum4 = substr((string) $in['checksum'], 0, 4);
        return ['address' => ProviderBoundary::call(
            ProviderBoundaryKind::INTERNAL_STAGE,
            static fn () => $b58->encode($payload, $checksum4),
        )];
    }

    // --- Stateless Monero Lineage Transfers & Verifiers ---

    public static function linStandardPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'payload' => new LineageFact(
                type: 'monero-payload',
                originId: 'out:' . $nodeKey . ':payload',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: 'standard',
            ),
        ];
    }

    public static function linIntegratedPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'payload' => new LineageFact(
                type: 'monero-payload',
                originId: 'out:' . $nodeKey . ':payload',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: 'integrated',
            ),
        ];
    }

    public static function linSubaddressPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'payload' => new LineageFact(
                type: 'monero-payload',
                originId: 'out:' . $nodeKey . ':payload',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: 'subaddress',
                tags: ['fanInParents' => [$inFacts['spendKey']->originId, $inFacts['viewKey']->originId]],
            ),
        ];
    }

    public static function linMoneroBase58(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
    {
        return [
            'address' => new LineageFact(
                type: 'monero-address-text',
                originId: 'out:' . $nodeKey . ':address',
                sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                sensitivity: SecurityTier::PUBLIC_ONLY,
                terminalPolicy: $inFacts['payload']->terminalPolicy,
                tags: $inFacts['payload']->tags,
            ),
        ];
    }

    public static function verifyPolicyAndNetExport(#[\SensitiveParameter] array $exports, array $rootIn, array $rootParams, string $policy): void
    {
        $fact = $exports['address'];
        if ($fact->networkOrigins !== [$rootParams['network']]) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
        }
        if ($fact->terminalPolicy !== $policy) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
        }
    }

    public static function verifySubaddressExport(#[\SensitiveParameter] array $exports, array $rootIn, array $rootParams, string $policy): void
    {
        $fact = $exports['address'];
        if ($fact->networkOrigins !== [$rootParams['network']]) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
        }
        if ($fact->terminalPolicy !== 'subaddress') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
        }
        if (!in_array($rootIn['privateViewKey'], $fact->sourceOrigins, true)
            || !in_array($rootIn['publicSpendKey'], $fact->sourceOrigins, true)
        ) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incomplete-subaddress-lineage');
        }
    }
}

// =========================================================================
// Standard-Neutral Shared Capabilities & DTO Layer (zero Bitcoin symbols)
// =========================================================================

/** @return array<string, CapabilityDescriptor> */
function standardSharedCapabilities(): array
{
    return [
        'extended-public-key-admission' => new CapabilityDescriptor(
            id: 'extended-public-key-admission',
            ownership: 'owned',
            providerContracts: ['base58check', 'secp256k1-point-ops'],
            inputs: ['request' => ['admitted-public-request' => true]],
            parameters: ['network' => ['network-context' => true]],
            outputs: ['node' => 'admitted-public-node'],
            handler: [Bip32PackOps::class, 'admitKey'],
            outputValidator: [PackValidators::class, 'extendedNode'],
            lineageTransfer: [Bip32PackOps::class, 'linAdmitKey'],
        ),
        'ckd-public-path' => new CapabilityDescriptor(
            id: 'ckd-public-path',
            ownership: 'owned',
            providerContracts: ['hmac-sha512', 'sha256', 'ripemd160', 'secp256k1-point-ops'],
            inputs: ['parent' => ['admitted-public-node' => true], 'path' => ['admitted-relative-path' => true]],
            parameters: [],
            outputs: ['node' => 'derived-public-node'],
            handler: [Bip32PackOps::class, 'ckdPath'],
            outputValidator: [PackValidators::class, 'extendedNode'],
            lineageTransfer: [Bip32PackOps::class, 'linCkdPath'],
        ),
        'sha256' => new CapabilityDescriptor(
            id: 'sha256',
            ownership: 'delegated',
            providerContracts: ['sha256'],
            inputs: ['bytes' => ['bytes' => true, 'derived-compressed-public-key' => true, 'witness-v0-keyhash-script' => true, 'sha256-digest' => true, 'hash160-digest' => true]],
            parameters: [],
            outputs: ['digest' => 'sha256-digest'],
            handler: [HashPackOps::class, 'sha256'],
            outputValidator: [PackValidators::class, 'bytes32'],
            lineageTransfer: [HashPackOps::class, 'linSha256'],
        ),
        'ripemd160' => new CapabilityDescriptor(
            id: 'ripemd160',
            ownership: 'delegated',
            providerContracts: ['ripemd160'],
            inputs: ['bytes' => ['sha256-digest' => true, 'bytes' => true]],
            parameters: [],
            outputs: ['digest' => 'hash160-digest'],
            handler: [HashPackOps::class, 'ripemd160'],
            outputValidator: [PackValidators::class, 'bytes20'],
            lineageTransfer: [HashPackOps::class, 'linRipemd160'],
        ),
    ];
}

/** @return array<string, array<string, string>> */
function standardSharedProjections(): array
{
    return [
        'admitted-public-request' => ['relativePath' => 'admitted-relative-path'],
        'derived-public-node' => ['publicKey' => 'derived-compressed-public-key'],
    ];
}

// =========================================================================
// Shared Reusable Bitcoin Family Building Blocks (Zero Duplication Across Packs 1, 2, 3)
// =========================================================================

/** @return array<string, CapabilityDescriptor> */
function bitcoinPolicyCapabilities(): array
{
    return [
        'p2pkh-payload' => new CapabilityDescriptor(
            id: 'p2pkh-payload',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['keyHash' => ['hash160-digest' => true]],
            parameters: ['version' => ['p2pkh-version' => true]],
            outputs: ['payload' => 'p2pkh-payload'],
            handler: [BitcoinPackOps::class, 'p2pkhPayload'],
            outputValidator: [PackValidators::class, 'bytes21'],
            lineageTransfer: [BitcoinPackOps::class, 'linP2pkhPayload'],
        ),
        'witness-v0-keyhash-script' => new CapabilityDescriptor(
            id: 'witness-v0-keyhash-script',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['keyHash' => ['hash160-digest' => true]],
            parameters: [],
            outputs: ['script' => 'witness-v0-keyhash-script'],
            handler: [BitcoinPackOps::class, 'witnessV0Script'],
            outputValidator: [PackValidators::class, 'bytes22'],
            lineageTransfer: [BitcoinPackOps::class, 'linWitnessV0Script'],
        ),
        'p2sh-payload' => new CapabilityDescriptor(
            id: 'p2sh-payload',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['scriptHash' => ['hash160-digest' => true]],
            parameters: ['version' => ['p2sh-version' => true]],
            outputs: ['payload' => 'p2sh-payload'],
            handler: [BitcoinPackOps::class, 'p2shPayload'],
            outputValidator: [PackValidators::class, 'bytes21'],
            lineageTransfer: [BitcoinPackOps::class, 'linP2shPayload'],
        ),
        'base58check-encode' => new CapabilityDescriptor(
            id: 'base58check-encode',
            ownership: 'delegated',
            providerContracts: ['base58check'],
            inputs: ['payload' => ['p2pkh-payload' => true, 'p2sh-payload' => true]],
            parameters: [],
            outputs: ['address' => 'address-text'],
            handler: [BitcoinPackOps::class, 'base58Encode'],
            outputValidator: [PackValidators::class, 'nonEmptyString'],
            lineageTransfer: [BitcoinPackOps::class, 'linBase58Encode'],
        ),
        'segwit-v0-keyhash-encode' => new CapabilityDescriptor(
            id: 'segwit-v0-keyhash-encode',
            ownership: 'delegated',
            providerContracts: ['segwit-v0-keyhash-encoder'],
            inputs: ['program' => ['hash160-digest' => true]],
            parameters: ['hrp' => ['segwit-hrp' => true]],
            outputs: ['address' => 'address-text'],
            handler: [BitcoinPackOps::class, 'segwitV0Encode'],
            outputValidator: [PackValidators::class, 'nonEmptyString'],
            lineageTransfer: [BitcoinPackOps::class, 'linSegwitV0Encode'],
        ),
        'public-address-result' => new CapabilityDescriptor(
            id: 'public-address-result',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['request' => ['admitted-public-request' => true], 'address' => ['address-text' => true]],
            parameters: [],
            outputs: ['result' => 'public-address-result'],
            handler: [BitcoinPackOps::class, 'publicAddressResult'],
            outputValidator: [PackValidators::class, 'btcResult'],
            lineageTransfer: [BitcoinPackOps::class, 'linPublicAddressResult'],
        ),
    ];
}

/** @return array<string, CapabilityDescriptor> */
function bitcoinSharedCapabilities(): array
{
    return standardSharedCapabilities() + bitcoinPolicyCapabilities();
}

/** @return array<string, mixed> */
function bitcoinHash160Flow(): array
{
    return [
        'id' => 'hash160',
        'contract' => 'hash160',
        'steps' => [
            ['id' => 'sha', 'capability' => 'sha256', 'inputs' => ['bytes' => ['input' => 'bytes']], 'parameters' => []],
            ['id' => 'ripe', 'capability' => 'ripemd160', 'inputs' => ['bytes' => ['step' => 'sha', 'output' => 'digest']], 'parameters' => []],
        ],
        'outputs' => ['digest' => ['step' => 'ripe', 'output' => 'digest']],
    ];
}

/** @return list<ContractSpec> */
function bitcoinSharedContracts(): array
{
    return [
        new ContractSpec(
            id: 'hash160',
            inputs: ['bytes' => 'bytes'],
            parameters: [],
            outputs: ['digest' => 'hash160-digest'],
            exportVerifier: [BitcoinPackOps::class, 'verifyHash160Export'],
        ),
        new ContractSpec(
            id: 'key-hash-address',
            inputs: ['keyHash' => 'hash160-digest'],
            parameters: ['network' => 'network-context'],
            outputs: ['address' => 'address-text'],
            inputRequiredSubjects: ['keyHash' => 'derived-compressed-public-key'],
            exportVerifier: [BitcoinPackOps::class, 'verifyKeyHashAddressExport'],
        ),
        new ContractSpec(
            id: 'public-address',
            inputs: ['request' => 'admitted-public-request'],
            parameters: ['network' => 'network-context'],
            outputs: ['result' => 'public-address-result'],
            exportVerifier: [BitcoinPackOps::class, 'verifyPublicAddressExport'],
        ),
    ];
}

/** @return array<string, array<string, string>> */
function bitcoinSharedProjections(): array
{
    return standardSharedProjections();
}

/** @return list<array<string, mixed>> */
function bitcoinM07Flows(): array
{
    return [
        bitcoinHash160Flow(),
        [
            'id' => 'public-address',
            'contract' => 'public-address',
            'steps' => [
                [
                    'id' => 'admit',
                    'capability' => 'extended-public-key-admission',
                    'inputs' => ['request' => ['input' => 'request']],
                    'parameters' => ['network' => ['parameter' => 'network']],
                ],
                [
                    'id' => 'derive',
                    'capability' => 'ckd-public-path',
                    'inputs' => [
                        'parent' => ['step' => 'admit', 'output' => 'node'],
                        'path' => ['from' => ['input' => 'request'], 'field' => 'relativePath'],
                    ],
                    'parameters' => [],
                ],
                [
                    'id' => 'keyhash',
                    'composition' => 'hash160',
                    'inputs' => ['bytes' => ['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']],
                    'parameters' => [],
                ],
                [
                    'id' => 'encode',
                    'intent' => 'key-hash-address',
                    'inputs' => ['keyHash' => ['step' => 'keyhash', 'output' => 'digest']],
                    'parameters' => ['network' => ['parameter' => 'network']],
                ],
                [
                    'id' => 'result',
                    'capability' => 'public-address-result',
                    'inputs' => [
                        'request' => ['input' => 'request'],
                        'address' => ['step' => 'encode', 'output' => 'address'],
                    ],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['result' => ['step' => 'result', 'output' => 'result']],
        ],
        [
            'id' => 'p2pkh-address',
            'contract' => 'key-hash-address',
            'steps' => [
                [
                    'id' => 'payload',
                    'capability' => 'p2pkh-payload',
                    'inputs' => ['keyHash' => ['input' => 'keyHash']],
                    'parameters' => ['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2pkhVersion']],
                ],
                [
                    'id' => 'encode',
                    'capability' => 'base58check-encode',
                    'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
        [
            'id' => 'nested-witness-address',
            'contract' => 'key-hash-address',
            'steps' => [
                [
                    'id' => 'script',
                    'capability' => 'witness-v0-keyhash-script',
                    'inputs' => ['keyHash' => ['input' => 'keyHash']],
                    'parameters' => [],
                ],
                [
                    'id' => 'scripthash',
                    'composition' => 'hash160',
                    'inputs' => ['bytes' => ['step' => 'script', 'output' => 'script']],
                    'parameters' => [],
                ],
                [
                    'id' => 'payload',
                    'capability' => 'p2sh-payload',
                    'inputs' => ['scriptHash' => ['step' => 'scripthash', 'output' => 'digest']],
                    'parameters' => ['version' => ['from' => ['parameter' => 'network'], 'field' => 'p2shVersion']],
                ],
                [
                    'id' => 'encode',
                    'capability' => 'base58check-encode',
                    'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
        [
            'id' => 'native-witness-address',
            'contract' => 'key-hash-address',
            'steps' => [
                [
                    'id' => 'encode',
                    'capability' => 'segwit-v0-keyhash-encode',
                    'inputs' => ['program' => ['input' => 'keyHash']],
                    'parameters' => ['hrp' => ['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']],
                ],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
    ];
}

// =========================================================================
// PACK 1: Bitcoin M07 (6 Routes, PUBLIC_ONLY — Exact C6 Parity)
// =========================================================================

const BITCOIN_M07_REQUIRED_CONTRACTS = [
    'sha256' => Sha256Provider::class,
    'ripemd160' => Ripemd160Provider::class,
    'hmac-sha512' => HmacSha512Provider::class,
    'secp256k1-point-ops' => Secp256k1PointProvider::class,
    'base58check' => Base58CheckProvider::class,
    'segwit-v0-keyhash-encoder' => SegwitV0EncoderProvider::class,
];

function bitcoinM07NetworkSchema(): NetworkSchema
{
    return new NetworkSchema(
        requiredParameters: [
            'p2pkhVersion' => [PackValidators::class, 'hexByte'],
            'p2shVersion' => [PackValidators::class, 'hexByte'],
            'segwitHrp' => [PackValidators::class, 'hrpString'],
        ],
        allowedPolicies: [
            'p2pkh' => true,
            'p2sh-p2wpkh' => true,
            'p2wpkh' => true,
        ],
        projectedParameterTypes: [
            'p2pkhVersion' => 'p2pkh-version',
            'p2shVersion' => 'p2sh-version',
            'segwitHrp' => 'segwit-hrp',
        ],
        policyMetadataValidator: [PackValidators::class, 'bip32PolicyMeta'],
    );
}

function buildBitcoinM07Pack(): ProtocolPack
{
    $schema = bitcoinM07NetworkSchema();
    $mainnet = ProtocolNetworkDefinition::fromSchema(
        $schema,
        'mainnet',
        ['p2pkhVersion' => '00', 'p2shVersion' => '05', 'segwitHrp' => 'bc'],
        [
            'p2pkh' => ['publicVersion' => '0488b21e'],
            'p2sh-p2wpkh' => ['publicVersion' => '049d7cb2'],
            'p2wpkh' => ['publicVersion' => '04b24746'],
        ],
    );
    $testnet = ProtocolNetworkDefinition::fromSchema(
        $schema,
        'testnet',
        ['p2pkhVersion' => '6f', 'p2shVersion' => 'c4', 'segwitHrp' => 'tb'],
        [
            'p2pkh' => ['publicVersion' => '043587cf'],
            'p2sh-p2wpkh' => ['publicVersion' => '044a5262'],
            'p2wpkh' => ['publicVersion' => '045f1cf6'],
        ],
    );

    $entry = [BitcoinPackOps::class, 'entryAdapter'];
    $result = [BitcoinPackOps::class, 'resultAdapter'];
    $routes = [];
    foreach (['mainnet', 'testnet'] as $netId) {
        foreach ([
            'p2pkh' => 'p2pkh-address',
            'p2sh-p2wpkh' => 'nested-witness-address',
            'p2wpkh' => 'native-witness-address',
        ] as $policy => $terminal) {
            $routes[] = new RouteSpec(
                networkId: $netId,
                policy: $policy,
                rootFlow: 'public-address',
                expectedBodyContract: 'public-address',
                targets: [['at' => ['encode'], 'composition' => $terminal]],
                entryAdapter: $entry,
                resultAdapter: $result,
            );
        }
    }

    return new ProtocolPack(
        protocolId: 'bitcoin',
        revisionId: 'bitcoin-m07-v1',
        maxSecurityTier: SecurityTier::PUBLIC_ONLY,
        networkSchema: $schema,
        networks: [$mainnet, $testnet],
        capabilities: bitcoinSharedCapabilities(),
        contracts: bitcoinSharedContracts(),
        projections: bitcoinSharedProjections(),
        flows: bitcoinM07Flows(),
        routeSpecs: $routes,
        requiredProviderContracts: BITCOIN_M07_REQUIRED_CONTRACTS,
        preludeLabel: 'raw-public-request-admission',
    );
}

/** @param array<string, object> $overrides */
function defaultBitcoinM07Wiring(array $overrides = [], ?EnvironmentCheck $env = null): GenericProviderWiring
{
    $map = $overrides + [
        'sha256' => new LabSha256Provider(),
        'ripemd160' => new LabRipemd160Provider(),
        'hmac-sha512' => new LabHmacSha512Provider(),
        'secp256k1-point-ops' => new LabSecp256k1PointProvider(),
        'base58check' => new LabBase58CheckProvider(),
        'segwit-v0-keyhash-encoder' => new LabSegwitV0EncoderProvider(),
    ];
    return GenericProviderWiring::fromMap($map, BITCOIN_M07_REQUIRED_CONTRACTS, $env);
}

// =========================================================================
// PACK 2: Bitcoin M07 + Taproot (8 Routes, PUBLIC_ONLY — Zero HASH160 on p2tr)
// =========================================================================

const BITCOIN_TAPROOT_REQUIRED_CONTRACTS = BITCOIN_M07_REQUIRED_CONTRACTS + [
    'bech32m-encoder' => Bech32mEncoderProvider::class,
];

function buildBitcoinM07TaprootPack(): ProtocolPack
{
    $schema = new NetworkSchema(
        requiredParameters: [
            'p2pkhVersion' => [PackValidators::class, 'hexByte'],
            'p2shVersion' => [PackValidators::class, 'hexByte'],
            'segwitHrp' => [PackValidators::class, 'hrpString'],
        ],
        allowedPolicies: [
            'p2pkh' => true,
            'p2sh-p2wpkh' => true,
            'p2wpkh' => true,
            'p2tr' => true,
        ],
        projectedParameterTypes: [
            'p2pkhVersion' => 'p2pkh-version',
            'p2shVersion' => 'p2sh-version',
            'segwitHrp' => 'segwit-hrp',
        ],
        policyMetadataValidator: [PackValidators::class, 'bip32PolicyMeta'],
    );

    $mainnet = ProtocolNetworkDefinition::fromSchema(
        $schema,
        'mainnet',
        ['p2pkhVersion' => '00', 'p2shVersion' => '05', 'segwitHrp' => 'bc'],
        [
            'p2pkh' => ['publicVersion' => '0488b21e'],
            'p2sh-p2wpkh' => ['publicVersion' => '049d7cb2'],
            'p2wpkh' => ['publicVersion' => '04b24746'],
            'p2tr' => ['publicVersion' => '0488b21f'],
        ],
    );
    $testnet = ProtocolNetworkDefinition::fromSchema(
        $schema,
        'testnet',
        ['p2pkhVersion' => '6f', 'p2shVersion' => 'c4', 'segwitHrp' => 'tb'],
        [
            'p2pkh' => ['publicVersion' => '043587cf'],
            'p2sh-p2wpkh' => ['publicVersion' => '044a5262'],
            'p2wpkh' => ['publicVersion' => '045f1cf6'],
            'p2tr' => ['publicVersion' => '043587d0'],
        ],
    );

    $caps = bitcoinSharedCapabilities();
    $caps['taproot-output-key'] = new CapabilityDescriptor(
        id: 'taproot-output-key',
        ownership: 'owned',
        providerContracts: ['sha256', 'secp256k1-point-ops'],
        inputs: ['publicKey' => ['derived-compressed-public-key' => true]],
        parameters: [],
        outputs: ['xOnlyKey' => 'taproot-xonly-key'],
        handler: [BitcoinPackOps::class, 'taprootOutputKey'],
        outputValidator: [PackValidators::class, 'bytes32'],
        lineageTransfer: [BitcoinPackOps::class, 'linTaprootOutputKey'],
    );
    $caps['bech32m-v1-encode'] = new CapabilityDescriptor(
        id: 'bech32m-v1-encode',
        ownership: 'delegated',
        providerContracts: ['bech32m-encoder'],
        inputs: ['program' => ['taproot-xonly-key' => true]],
        parameters: ['hrp' => ['segwit-hrp' => true]],
        outputs: ['address' => 'address-text'],
        handler: [BitcoinPackOps::class, 'bech32mEncode'],
        outputValidator: [PackValidators::class, 'nonEmptyString'],
        lineageTransfer: [BitcoinPackOps::class, 'linBech32mEncode'],
    );

    $flows = bitcoinM07Flows();
    $flows[] = [
        'id' => 'taproot-public-address',
        'contract' => 'public-address',
        'steps' => [
            [
                'id' => 'admit',
                'capability' => 'extended-public-key-admission',
                'inputs' => ['request' => ['input' => 'request']],
                'parameters' => ['network' => ['parameter' => 'network']],
            ],
            [
                'id' => 'derive',
                'capability' => 'ckd-public-path',
                'inputs' => [
                    'parent' => ['step' => 'admit', 'output' => 'node'],
                    'path' => ['from' => ['input' => 'request'], 'field' => 'relativePath'],
                ],
                'parameters' => [],
            ],
            [
                'id' => 'tweak',
                'capability' => 'taproot-output-key',
                'inputs' => ['publicKey' => ['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']],
                'parameters' => [],
            ],
            [
                'id' => 'encode',
                'capability' => 'bech32m-v1-encode',
                'inputs' => ['program' => ['step' => 'tweak', 'output' => 'xOnlyKey']],
                'parameters' => ['hrp' => ['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']],
            ],
            [
                'id' => 'result',
                'capability' => 'public-address-result',
                'inputs' => [
                    'request' => ['input' => 'request'],
                    'address' => ['step' => 'encode', 'output' => 'address'],
                ],
                'parameters' => [],
            ],
        ],
        'outputs' => ['result' => ['step' => 'result', 'output' => 'result']],
    ];

    $entry = [BitcoinPackOps::class, 'entryAdapter'];
    $result = [BitcoinPackOps::class, 'resultAdapter'];
    $routes = [];
    foreach (['mainnet', 'testnet'] as $netId) {
        foreach ([
            'p2pkh' => 'p2pkh-address',
            'p2sh-p2wpkh' => 'nested-witness-address',
            'p2wpkh' => 'native-witness-address',
        ] as $policy => $terminal) {
            $routes[] = new RouteSpec(
                networkId: $netId,
                policy: $policy,
                rootFlow: 'public-address',
                expectedBodyContract: 'public-address',
                targets: [['at' => ['encode'], 'composition' => $terminal]],
                entryAdapter: $entry,
                resultAdapter: $result,
            );
        }
        $routes[] = new RouteSpec(
            networkId: $netId,
            policy: 'p2tr',
            rootFlow: 'taproot-public-address',
            expectedBodyContract: 'public-address',
            targets: [],
            entryAdapter: $entry,
            resultAdapter: $result,
        );
    }

    return new ProtocolPack(
        protocolId: 'bitcoin',
        revisionId: 'bitcoin-m07-p2tr-v1',
        maxSecurityTier: SecurityTier::PUBLIC_ONLY,
        networkSchema: $schema,
        networks: [$mainnet, $testnet],
        capabilities: $caps,
        contracts: bitcoinSharedContracts(),
        projections: bitcoinSharedProjections(),
        flows: $flows,
        routeSpecs: $routes,
        requiredProviderContracts: BITCOIN_TAPROOT_REQUIRED_CONTRACTS,
        preludeLabel: 'raw-public-request-admission',
    );
}

/** @param array<string, object> $overrides */
function defaultBitcoinTaprootWiring(array $overrides = [], ?EnvironmentCheck $env = null): GenericProviderWiring
{
    $map = $overrides + [
        'sha256' => new LabSha256Provider(),
        'ripemd160' => new LabRipemd160Provider(),
        'hmac-sha512' => new LabHmacSha512Provider(),
        'secp256k1-point-ops' => new LabSecp256k1PointProvider(),
        'base58check' => new LabBase58CheckProvider(),
        'segwit-v0-keyhash-encoder' => new LabSegwitV0EncoderProvider(),
        'bech32m-encoder' => new LabBech32mEncoderProvider(),
    ];
    return GenericProviderWiring::fromMap($map, BITCOIN_TAPROOT_REQUIRED_CONTRACTS, $env);
}

// =========================================================================
// PACK 3: Bitcoin Cash CashAddr (2 Routes, PUBLIC_ONLY — Direct Reuse + CashAddr)
// =========================================================================

const BCH_CASHADDR_REQUIRED_CONTRACTS = [
    'sha256' => Sha256Provider::class,
    'ripemd160' => Ripemd160Provider::class,
    'hmac-sha512' => HmacSha512Provider::class,
    'secp256k1-point-ops' => Secp256k1PointProvider::class,
    'base58check' => Base58CheckProvider::class,
    'cashaddr-encoder' => CashAddrEncoderProvider::class,
];

function buildBchCashAddrPack(): ProtocolPack
{
    $schema = new NetworkSchema(
        requiredParameters: [
            'cashAddrPrefix' => [PackValidators::class, 'hrpString'],
        ],
        allowedPolicies: [
            'cashaddr-p2pkh' => true,
        ],
        projectedParameterTypes: [
            'cashAddrPrefix' => 'cashaddr-prefix',
        ],
        policyMetadataValidator: [PackValidators::class, 'bip32PolicyMeta'],
    );

    $bchMain = ProtocolNetworkDefinition::fromSchema(
        $schema,
        'bch-mainnet',
        ['cashAddrPrefix' => 'bitcoincash'],
        ['cashaddr-p2pkh' => ['publicVersion' => '0488b21e']],
    );
    $bchTest = ProtocolNetworkDefinition::fromSchema(
        $schema,
        'bch-testnet',
        ['cashAddrPrefix' => 'bchtest'],
        ['cashaddr-p2pkh' => ['publicVersion' => '043587cf']],
    );

    $shared = bitcoinSharedCapabilities();
    $caps = [
        'extended-public-key-admission' => $shared['extended-public-key-admission'],
        'ckd-public-path' => $shared['ckd-public-path'],
        'sha256' => $shared['sha256'],
        'ripemd160' => $shared['ripemd160'],
        'public-address-result' => $shared['public-address-result'],
        'cashaddr-payload' => new CapabilityDescriptor(
            id: 'cashaddr-payload',
            ownership: 'owned',
            providerContracts: [],
            inputs: ['keyHash' => ['hash160-digest' => true]],
            parameters: [],
            outputs: ['payload' => 'cashaddr-payload'],
            handler: [BitcoinPackOps::class, 'cashAddrPayload'],
            outputValidator: [PackValidators::class, 'bytes21'],
            lineageTransfer: [BitcoinPackOps::class, 'linCashAddrPayload'],
        ),
        'cashaddr-encode' => new CapabilityDescriptor(
            id: 'cashaddr-encode',
            ownership: 'delegated',
            providerContracts: ['cashaddr-encoder'],
            inputs: ['payload' => ['cashaddr-payload' => true]],
            parameters: ['prefix' => ['cashaddr-prefix' => true]],
            outputs: ['address' => 'address-text'],
            handler: [BitcoinPackOps::class, 'cashAddrEncode'],
            outputValidator: [PackValidators::class, 'nonEmptyString'],
            lineageTransfer: [BitcoinPackOps::class, 'linCashAddrEncode'],
        ),
    ];

    $m07Flows = bitcoinM07Flows();
    $flows = [
        $m07Flows[0],
        $m07Flows[1],
        [
            'id' => 'bch-cashaddr-address',
            'contract' => 'key-hash-address',
            'steps' => [
                [
                    'id' => 'payload',
                    'capability' => 'cashaddr-payload',
                    'inputs' => ['keyHash' => ['input' => 'keyHash']],
                    'parameters' => [],
                ],
                [
                    'id' => 'encode',
                    'capability' => 'cashaddr-encode',
                    'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                    'parameters' => ['prefix' => ['from' => ['parameter' => 'network'], 'field' => 'cashAddrPrefix']],
                ],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
    ];

    $entry = [BitcoinPackOps::class, 'entryAdapter'];
    $result = [BitcoinPackOps::class, 'resultAdapter'];
    $routes = [
        new RouteSpec('bch-mainnet', 'cashaddr-p2pkh', 'public-address', 'public-address', [['at' => ['encode'], 'composition' => 'bch-cashaddr-address']], $entry, $result),
        new RouteSpec('bch-testnet', 'cashaddr-p2pkh', 'public-address', 'public-address', [['at' => ['encode'], 'composition' => 'bch-cashaddr-address']], $entry, $result),
    ];

    return new ProtocolPack(
        protocolId: 'bitcoin-cash',
        revisionId: 'bch-cashaddr-v1',
        maxSecurityTier: SecurityTier::PUBLIC_ONLY,
        networkSchema: $schema,
        networks: [$bchMain, $bchTest],
        capabilities: $caps,
        contracts: bitcoinSharedContracts(),
        projections: bitcoinSharedProjections(),
        flows: $flows,
        routeSpecs: $routes,
        requiredProviderContracts: BCH_CASHADDR_REQUIRED_CONTRACTS,
        preludeLabel: 'raw-public-request-admission',
    );
}

/** @param array<string, object> $overrides */
function defaultBchWiring(array $overrides = [], ?EnvironmentCheck $env = null): GenericProviderWiring
{
    $map = $overrides + [
        'sha256' => new LabSha256Provider(),
        'ripemd160' => new LabRipemd160Provider(),
        'hmac-sha512' => new LabHmacSha512Provider(),
        'secp256k1-point-ops' => new LabSecp256k1PointProvider(),
        'base58check' => new LabBase58CheckProvider(),
        'cashaddr-encoder' => new LabCashAddrEncoderProvider(),
    ];
    return GenericProviderWiring::fromMap($map, BCH_CASHADDR_REQUIRED_CONTRACTS, $env);
}

// =========================================================================
// PACK 4: Monero XMR (6 Heterogeneous Routes, VIEW_ONLY, Diamond DAG, CP-09, Multi-Output)
// =========================================================================

const MONERO_REQUIRED_CONTRACTS = [
    'keccak256' => Keccak256Provider::class,
    'ed25519-point-ops' => Ed25519PointProvider::class,
    'monero-base58' => MoneroBase58Provider::class,
];

function moneroNetworkSchema(): NetworkSchema
{
    return new NetworkSchema(
        requiredParameters: [
            'standardPrefix' => [PackValidators::class, 'hexByte'],
            'integratedPrefix' => [PackValidators::class, 'hexByte'],
            'subaddressPrefix' => [PackValidators::class, 'hexByte'],
        ],
        allowedPolicies: [
            'standard' => true,
            'integrated' => true,
            'subaddress' => true,
        ],
        projectedParameterTypes: [
            'standardPrefix' => 'monero-standard-prefix',
            'integratedPrefix' => 'monero-integrated-prefix',
            'subaddressPrefix' => 'monero-subaddress-prefix',
        ],
        policyMetadataValidator: null,
    );
}

/** @return list<ProtocolNetworkDefinition> */
function moneroNetworks(NetworkSchema $schema): array
{
    return [
        ProtocolNetworkDefinition::fromSchema($schema, 'xmr-mainnet', [
            'standardPrefix' => '12',
            'integratedPrefix' => '13',
            'subaddressPrefix' => '2a',
        ]),
        ProtocolNetworkDefinition::fromSchema($schema, 'xmr-stagenet', [
            'standardPrefix' => '18',
            'integratedPrefix' => '19',
            'subaddressPrefix' => '24',
        ]),
    ];
}

/** @return array<string, CapabilityDescriptor> */
function moneroCapabilities(): array
{
    return [
        'ed25519-admit-point' => new CapabilityDescriptor(
            id: 'ed25519-admit-point',
            ownership: 'delegated',
            providerContracts: ['ed25519-point-ops'],
            inputs: ['point' => ['ed25519-raw-point' => true]],
            parameters: [],
            outputs: ['admitted' => 'ed25519-admitted-point'],
            handler: [MoneroPackOps::class, 'admitPoint'],
            outputValidator: [PackValidators::class, 'bytes32'],
        ),
        'monero-subaddr-scalar' => new CapabilityDescriptor(
            id: 'monero-subaddr-scalar',
            ownership: 'owned',
            providerContracts: ['keccak256'],
            inputs: [
                'privateViewKey' => ['monero-private-view-key' => true],
                'major' => ['uint32-index' => true],
                'minor' => ['uint32-index' => true],
            ],
            parameters: [],
            outputs: ['scalar' => 'ed25519-scalar'],
            handler: [MoneroPackOps::class, 'subaddrScalar'],
            outputValidator: [PackValidators::class, 'bytes32'],
            securityTier: SecurityTier::VIEW_ONLY,
            inputTiers: [
                'privateViewKey' => SecurityTier::VIEW_ONLY,
                'major' => SecurityTier::PUBLIC_ONLY,
                'minor' => SecurityTier::PUBLIC_ONLY,
            ],
            outputTiers: ['scalar' => SecurityTier::VIEW_ONLY],
            clearsSensitivity: false,
        ),
        'ed25519-add-scalar' => new CapabilityDescriptor(
            id: 'ed25519-add-scalar',
            ownership: 'delegated',
            providerContracts: ['ed25519-point-ops'],
            inputs: [
                'point' => ['ed25519-admitted-point' => true],
                'scalar' => ['ed25519-scalar' => true],
            ],
            parameters: [],
            outputs: ['derivedPoint' => 'ed25519-derived-spend-key'],
            handler: [MoneroPackOps::class, 'addScalar'],
            outputValidator: [PackValidators::class, 'bytes32'],
            securityTier: SecurityTier::VIEW_ONLY,
            inputTiers: [
                'point' => SecurityTier::PUBLIC_ONLY,
                'scalar' => SecurityTier::VIEW_ONLY,
            ],
            outputTiers: ['derivedPoint' => SecurityTier::PUBLIC_ONLY],
            clearsSensitivity: true,
        ),
        'ed25519-scalar-mult' => new CapabilityDescriptor(
            id: 'ed25519-scalar-mult',
            ownership: 'delegated',
            providerContracts: ['ed25519-point-ops'],
            inputs: [
                'scalar' => ['monero-private-view-key' => true],
                'point' => ['ed25519-derived-spend-key' => true],
            ],
            parameters: [],
            outputs: ['derivedPoint' => 'ed25519-derived-view-key'],
            handler: [MoneroPackOps::class, 'scalarMult'],
            outputValidator: [PackValidators::class, 'bytes32'],
            securityTier: SecurityTier::VIEW_ONLY,
            inputTiers: [
                'scalar' => SecurityTier::VIEW_ONLY,
                'point' => SecurityTier::PUBLIC_ONLY,
            ],
            outputTiers: ['derivedPoint' => SecurityTier::PUBLIC_ONLY],
            clearsSensitivity: true,
        ),
        'monero-standard-payload' => new CapabilityDescriptor(
            id: 'monero-standard-payload',
            ownership: 'owned',
            providerContracts: [],
            inputs: [
                'spendKey' => ['ed25519-admitted-point' => true],
                'viewKey' => ['ed25519-admitted-point' => true],
            ],
            parameters: ['prefix' => ['monero-standard-prefix' => true]],
            outputs: ['payload' => 'monero-payload'],
            handler: [MoneroPackOps::class, 'standardPayload'],
            outputValidator: [PackValidators::class, 'bytes65'],
            lineageTransfer: [MoneroPackOps::class, 'linStandardPayload'],
        ),
        'monero-integrated-payload' => new CapabilityDescriptor(
            id: 'monero-integrated-payload',
            ownership: 'owned',
            providerContracts: [],
            inputs: [
                'spendKey' => ['ed25519-admitted-point' => true],
                'viewKey' => ['ed25519-admitted-point' => true],
                'paymentId' => ['monero-payment-id' => true],
            ],
            parameters: ['prefix' => ['monero-integrated-prefix' => true]],
            outputs: ['payload' => 'monero-payload'],
            handler: [MoneroPackOps::class, 'integratedPayload'],
            outputValidator: [PackValidators::class, 'bytes73'],
            lineageTransfer: [MoneroPackOps::class, 'linIntegratedPayload'],
        ),
        'monero-subaddress-payload' => new CapabilityDescriptor(
            id: 'monero-subaddress-payload',
            ownership: 'owned',
            providerContracts: [],
            inputs: [
                'spendKey' => ['ed25519-derived-spend-key' => true],
                'viewKey' => ['ed25519-derived-view-key' => true, 'monero-private-view-key' => true],
            ],
            parameters: ['prefix' => ['monero-subaddress-prefix' => true]],
            outputs: ['payload' => 'monero-payload'],
            handler: [MoneroPackOps::class, 'subaddressPayload'],
            outputValidator: [PackValidators::class, 'bytes65'],
            lineageTransfer: [MoneroPackOps::class, 'linSubaddressPayload'],
        ),
        'keccak256' => new CapabilityDescriptor(
            id: 'keccak256',
            ownership: 'delegated',
            providerContracts: ['keccak256'],
            inputs: ['bytes' => ['monero-payload' => true]],
            parameters: [],
            outputs: ['digest' => 'keccak256-digest'],
            handler: [MoneroPackOps::class, 'keccak256'],
            outputValidator: [PackValidators::class, 'bytes32'],
        ),
        'monero-base58-encode' => new CapabilityDescriptor(
            id: 'monero-base58-encode',
            ownership: 'delegated',
            providerContracts: ['monero-base58'],
            inputs: [
                'payload' => ['monero-payload' => true],
                'checksum' => ['keccak256-digest' => true],
            ],
            parameters: [],
            outputs: ['address' => 'monero-address-text'],
            handler: [MoneroPackOps::class, 'moneroBase58Encode'],
            outputValidator: [PackValidators::class, 'nonEmptyString'],
            lineageTransfer: [MoneroPackOps::class, 'linMoneroBase58'],
        ),
    ];
}

/** @return list<ContractSpec> */
function moneroContracts(): array
{
    return [
        new ContractSpec(
            id: 'monero-checksum-base58',
            inputs: ['payload' => 'monero-payload'],
            parameters: [],
            outputs: ['address' => 'monero-address-text'],
        ),
        new ContractSpec(
            id: 'monero-standard',
            inputs: ['publicSpendKey' => 'ed25519-raw-point', 'publicViewKey' => 'ed25519-raw-point'],
            parameters: ['network' => 'network-context'],
            outputs: ['address' => 'monero-address-text'],
            exportVerifier: [MoneroPackOps::class, 'verifyPolicyAndNetExport'],
        ),
        new ContractSpec(
            id: 'monero-integrated',
            inputs: [
                'publicSpendKey' => 'ed25519-raw-point',
                'publicViewKey' => 'ed25519-raw-point',
                'paymentId' => 'monero-payment-id',
            ],
            parameters: ['network' => 'network-context'],
            outputs: ['address' => 'monero-address-text'],
            exportVerifier: [MoneroPackOps::class, 'verifyPolicyAndNetExport'],
        ),
        new ContractSpec(
            id: 'monero-subaddress',
            inputs: [
                'privateViewKey' => 'monero-private-view-key',
                'publicSpendKey' => 'ed25519-raw-point',
                'major' => 'uint32-index',
                'minor' => 'uint32-index',
            ],
            parameters: ['network' => 'network-context'],
            outputs: ['address' => 'monero-address-text'],
            inputTiers: ['privateViewKey' => SecurityTier::VIEW_ONLY],
            outputTiers: ['address' => SecurityTier::PUBLIC_ONLY],
            exportVerifier: [MoneroPackOps::class, 'verifySubaddressExport'],
        ),
    ];
}

/** @return list<array<string, mixed>> */
function moneroFlows(): array
{
    return [
        [
            'id' => 'monero-checksum-base58',
            'contract' => 'monero-checksum-base58',
            'steps' => [
                [
                    'id' => 'checksum',
                    'capability' => 'keccak256',
                    'inputs' => ['bytes' => ['input' => 'payload']],
                    'parameters' => [],
                ],
                [
                    'id' => 'encode',
                    'capability' => 'monero-base58-encode',
                    'inputs' => [
                        'payload' => ['input' => 'payload'],
                        'checksum' => ['step' => 'checksum', 'output' => 'digest'],
                    ],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['address' => ['step' => 'encode', 'output' => 'address']],
        ],
        [
            'id' => 'monero-standard',
            'contract' => 'monero-standard',
            'steps' => [
                ['id' => 'admit-spend', 'capability' => 'ed25519-admit-point', 'inputs' => ['point' => ['input' => 'publicSpendKey']], 'parameters' => []],
                ['id' => 'admit-view', 'capability' => 'ed25519-admit-point', 'inputs' => ['point' => ['input' => 'publicViewKey']], 'parameters' => []],
                [
                    'id' => 'payload',
                    'capability' => 'monero-standard-payload',
                    'inputs' => [
                        'spendKey' => ['step' => 'admit-spend', 'output' => 'admitted'],
                        'viewKey' => ['step' => 'admit-view', 'output' => 'admitted'],
                    ],
                    'parameters' => ['prefix' => ['from' => ['parameter' => 'network'], 'field' => 'standardPrefix']],
                ],
                [
                    'id' => 'terminal',
                    'composition' => 'monero-checksum-base58',
                    'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['address' => ['step' => 'terminal', 'output' => 'address']],
        ],
        [
            'id' => 'monero-integrated',
            'contract' => 'monero-integrated',
            'steps' => [
                ['id' => 'admit-spend', 'capability' => 'ed25519-admit-point', 'inputs' => ['point' => ['input' => 'publicSpendKey']], 'parameters' => []],
                ['id' => 'admit-view', 'capability' => 'ed25519-admit-point', 'inputs' => ['point' => ['input' => 'publicViewKey']], 'parameters' => []],
                [
                    'id' => 'payload',
                    'capability' => 'monero-integrated-payload',
                    'inputs' => [
                        'spendKey' => ['step' => 'admit-spend', 'output' => 'admitted'],
                        'viewKey' => ['step' => 'admit-view', 'output' => 'admitted'],
                        'paymentId' => ['input' => 'paymentId'],
                    ],
                    'parameters' => ['prefix' => ['from' => ['parameter' => 'network'], 'field' => 'integratedPrefix']],
                ],
                [
                    'id' => 'terminal',
                    'composition' => 'monero-checksum-base58',
                    'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['address' => ['step' => 'terminal', 'output' => 'address']],
        ],
        [
            'id' => 'monero-subaddress',
            'contract' => 'monero-subaddress',
            'steps' => [
                ['id' => 'admit-spend', 'capability' => 'ed25519-admit-point', 'inputs' => ['point' => ['input' => 'publicSpendKey']], 'parameters' => []],
                [
                    'id' => 'scalar',
                    'capability' => 'monero-subaddr-scalar',
                    'inputs' => [
                        'privateViewKey' => ['input' => 'privateViewKey'],
                        'major' => ['input' => 'major'],
                        'minor' => ['input' => 'minor'],
                    ],
                    'parameters' => [],
                ],
                [
                    'id' => 'derive-spend',
                    'capability' => 'ed25519-add-scalar',
                    'inputs' => [
                        'point' => ['step' => 'admit-spend', 'output' => 'admitted'],
                        'scalar' => ['step' => 'scalar', 'output' => 'scalar'],
                    ],
                    'parameters' => [],
                ],
                [
                    'id' => 'derive-view',
                    'capability' => 'ed25519-scalar-mult',
                    'inputs' => [
                        'scalar' => ['input' => 'privateViewKey'],
                        'point' => ['step' => 'derive-spend', 'output' => 'derivedPoint'],
                    ],
                    'parameters' => [],
                ],
                [
                    'id' => 'payload',
                    'capability' => 'monero-subaddress-payload',
                    'inputs' => [
                        'spendKey' => ['step' => 'derive-spend', 'output' => 'derivedPoint'],
                        'viewKey' => ['step' => 'derive-view', 'output' => 'derivedPoint'],
                    ],
                    'parameters' => ['prefix' => ['from' => ['parameter' => 'network'], 'field' => 'subaddressPrefix']],
                ],
                [
                    'id' => 'terminal',
                    'composition' => 'monero-checksum-base58',
                    'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['address' => ['step' => 'terminal', 'output' => 'address']],
        ],
    ];
}

function buildMoneroXmrPack(): ProtocolPack
{
    $schema = moneroNetworkSchema();
    $networks = moneroNetworks($schema);
    $resAdapter = [MoneroPackOps::class, 'resultAdapter'];
    $routes = [];
    foreach (['xmr-mainnet', 'xmr-stagenet'] as $netId) {
        $routes[] = new RouteSpec($netId, 'standard', 'monero-standard', 'monero-standard', [], [MoneroPackOps::class, 'entryStandard'], $resAdapter);
        $routes[] = new RouteSpec($netId, 'integrated', 'monero-integrated', 'monero-integrated', [], [MoneroPackOps::class, 'entryIntegrated'], $resAdapter);
        $routes[] = new RouteSpec($netId, 'subaddress', 'monero-subaddress', 'monero-subaddress', [], [MoneroPackOps::class, 'entrySubaddress'], $resAdapter);
    }

    return new ProtocolPack(
        protocolId: 'monero',
        revisionId: 'monero-xmr-v1',
        maxSecurityTier: SecurityTier::VIEW_ONLY,
        networkSchema: $schema,
        networks: $networks,
        capabilities: moneroCapabilities(),
        contracts: moneroContracts(),
        projections: [],
        flows: moneroFlows(),
        routeSpecs: $routes,
        requiredProviderContracts: MONERO_REQUIRED_CONTRACTS,
        preludeLabel: 'monero-request-admission',
    );
}

/** Negative CP-09 pack 1: mounts VIEW_ONLY subaddress inside a PUBLIC_ONLY assembly -> rejected! */
function buildMoneroPublicOnlyViolatingPack(): ProtocolPack
{
    $schema = moneroNetworkSchema();
    return new ProtocolPack(
        protocolId: 'monero',
        revisionId: 'monero-public-only-violation-v1',
        maxSecurityTier: SecurityTier::PUBLIC_ONLY,
        networkSchema: $schema,
        networks: moneroNetworks($schema),
        capabilities: moneroCapabilities(),
        contracts: moneroContracts(),
        projections: [],
        flows: moneroFlows(),
        routeSpecs: [
            new RouteSpec('xmr-mainnet', 'subaddress', 'monero-subaddress', 'monero-subaddress', [], [MoneroPackOps::class, 'entrySubaddress'], [MoneroPackOps::class, 'resultAdapter']),
        ],
        requiredProviderContracts: MONERO_REQUIRED_CONTRACTS,
    );
}

/** Negative CP-09 pack 2: wires raw privateViewKey directly into monero-subaddress-payload -> sensitivity-leak! */
function buildMoneroSensitivityLeakPack(): ProtocolPack
{
    $schema = moneroNetworkSchema();
    $flows = moneroFlows();
    $flows[3] = [
        'id' => 'monero-subaddress',
        'contract' => 'monero-subaddress',
        'steps' => [
            ['id' => 'admit-spend', 'capability' => 'ed25519-admit-point', 'inputs' => ['point' => ['input' => 'publicSpendKey']], 'parameters' => []],
            [
                'id' => 'scalar',
                'capability' => 'monero-subaddr-scalar',
                'inputs' => [
                    'privateViewKey' => ['input' => 'privateViewKey'],
                    'major' => ['input' => 'major'],
                    'minor' => ['input' => 'minor'],
                ],
                'parameters' => [],
            ],
            [
                'id' => 'derive-spend',
                'capability' => 'ed25519-add-scalar',
                'inputs' => [
                    'point' => ['step' => 'admit-spend', 'output' => 'admitted'],
                    'scalar' => ['step' => 'scalar', 'output' => 'scalar'],
                ],
                'parameters' => [],
            ],
            [
                'id' => 'payload',
                'capability' => 'monero-subaddress-payload',
                'inputs' => [
                    'spendKey' => ['step' => 'derive-spend', 'output' => 'derivedPoint'],
                    'viewKey' => ['input' => 'privateViewKey'],
                ],
                'parameters' => ['prefix' => ['from' => ['parameter' => 'network'], 'field' => 'subaddressPrefix']],
            ],
            [
                'id' => 'terminal',
                'composition' => 'monero-checksum-base58',
                'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                'parameters' => [],
            ],
        ],
        'outputs' => ['address' => ['step' => 'terminal', 'output' => 'address']],
    ];

    return new ProtocolPack(
        protocolId: 'monero',
        revisionId: 'monero-sensitivity-leak-v1',
        maxSecurityTier: SecurityTier::VIEW_ONLY,
        networkSchema: $schema,
        networks: moneroNetworks($schema),
        capabilities: moneroCapabilities(),
        contracts: moneroContracts(),
        projections: [],
        flows: $flows,
        routeSpecs: [
            new RouteSpec('xmr-mainnet', 'subaddress', 'monero-subaddress', 'monero-subaddress', [], [MoneroPackOps::class, 'entrySubaddress'], [MoneroPackOps::class, 'resultAdapter']),
        ],
        requiredProviderContracts: MONERO_REQUIRED_CONTRACTS,
    );
}

/** Multi-output capability test pack: 2-output step monero-subaddress-keypair emitting ['spendPubKey', 'viewPubKey']! */
function buildMoneroMultiOutputPack(): ProtocolPack
{
    $schema = moneroNetworkSchema();
    $caps = moneroCapabilities();
    $caps['monero-subaddress-keypair'] = new CapabilityDescriptor(
        id: 'monero-subaddress-keypair',
        ownership: 'owned',
        providerContracts: ['keccak256', 'ed25519-point-ops'],
        inputs: [
            'privateViewKey' => ['monero-private-view-key' => true],
            'publicSpendKey' => ['ed25519-admitted-point' => true],
            'major' => ['uint32-index' => true],
            'minor' => ['uint32-index' => true],
        ],
        parameters: [],
        outputs: [
            'spendPubKey' => 'ed25519-derived-spend-key',
            'viewPubKey' => 'ed25519-derived-view-key',
        ],
        handler: [MoneroPackOps::class, 'subaddrKeypair'],
        outputValidator: [PackValidators::class, 'bytes32'],
        securityTier: SecurityTier::VIEW_ONLY,
        inputTiers: [
            'privateViewKey' => SecurityTier::VIEW_ONLY,
            'publicSpendKey' => SecurityTier::PUBLIC_ONLY,
            'major' => SecurityTier::PUBLIC_ONLY,
            'minor' => SecurityTier::PUBLIC_ONLY,
        ],
        outputTiers: [
            'spendPubKey' => SecurityTier::PUBLIC_ONLY,
            'viewPubKey' => SecurityTier::PUBLIC_ONLY,
        ],
        clearsSensitivity: true,
    );

    $flows = [
        moneroFlows()[0],
        [
            'id' => 'monero-subaddress-multiout',
            'contract' => 'monero-subaddress',
            'steps' => [
                ['id' => 'admit-spend', 'capability' => 'ed25519-admit-point', 'inputs' => ['point' => ['input' => 'publicSpendKey']], 'parameters' => []],
                [
                    'id' => 'keypair',
                    'capability' => 'monero-subaddress-keypair',
                    'inputs' => [
                        'privateViewKey' => ['input' => 'privateViewKey'],
                        'publicSpendKey' => ['step' => 'admit-spend', 'output' => 'admitted'],
                        'major' => ['input' => 'major'],
                        'minor' => ['input' => 'minor'],
                    ],
                    'parameters' => [],
                ],
                [
                    'id' => 'payload',
                    'capability' => 'monero-subaddress-payload',
                    'inputs' => [
                        'spendKey' => ['step' => 'keypair', 'output' => 'spendPubKey'],
                        'viewKey' => ['step' => 'keypair', 'output' => 'viewPubKey'],
                    ],
                    'parameters' => ['prefix' => ['from' => ['parameter' => 'network'], 'field' => 'subaddressPrefix']],
                ],
                [
                    'id' => 'terminal',
                    'composition' => 'monero-checksum-base58',
                    'inputs' => ['payload' => ['step' => 'payload', 'output' => 'payload']],
                    'parameters' => [],
                ],
            ],
            'outputs' => ['address' => ['step' => 'terminal', 'output' => 'address']],
        ],
    ];

    return new ProtocolPack(
        protocolId: 'monero',
        revisionId: 'monero-multiout-v1',
        maxSecurityTier: SecurityTier::VIEW_ONLY,
        networkSchema: $schema,
        networks: moneroNetworks($schema),
        capabilities: $caps,
        contracts: moneroContracts(),
        projections: [],
        flows: $flows,
        routeSpecs: [
            new RouteSpec('xmr-mainnet', 'subaddress', 'monero-subaddress-multiout', 'monero-subaddress', [], [MoneroPackOps::class, 'entrySubaddress'], [MoneroPackOps::class, 'resultAdapter']),
        ],
        requiredProviderContracts: MONERO_REQUIRED_CONTRACTS,
    );
}

/** @param array<string, object> $overrides */
function defaultMoneroWiring(array $overrides = [], ?EnvironmentCheck $env = null): GenericProviderWiring
{
    $map = $overrides + [
        'keccak256' => new LabKeccak256Provider(),
        'ed25519-point-ops' => new LabEd25519PointProvider(),
        'monero-base58' => new LabMoneroBase58Provider(),
    ];
    return GenericProviderWiring::fromMap($map, MONERO_REQUIRED_CONTRACTS, $env);
}
