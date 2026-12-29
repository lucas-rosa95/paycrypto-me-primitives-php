<?php

declare(strict_types=1);

// =============================================================================
// PIP-0003 M05 — Concrete Public PHP API Freeze Executable Probe
// =============================================================================
// Validates the frozen public PHP API surface (D1–D6), CoreProviderBridge (G11),
// clean-port BIP32/Bitcoin ops over the REAL Candidate A engine (G12–G17),
// M02 O06 precedence (stages 1 -> 4b -> 11), 3.3A serialization guards,
// weak-caller coercion resistance (strict_types=0), < 128 KiB composition setup
// cold budget (G18), and mandatory --real-vendor Simplito + Tuupola PhpEncoder
// execution.
//
// Isolated under PayCryptoMe\Primitives\FreezeLab\* to prevent any collision
// with M06+ production src/ autoloading.
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Bootstrap {
    require_once __DIR__ . '/fitness-lab/protocol-core-candidate-a.php';
}

// =============================================================================
// 1. Public Failure Surface: PayCryptoMe\Primitives\FreezeLab\Failure
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Failure {
    use const PayCryptoMe\FitnessLab\CandidateA\IDENTIFIER_PATTERN;

    enum FailureReason: string
    {
        case MALFORMED_INPUT = 'malformed_input';
        case UNSUPPORTED_INTENT = 'unsupported_intent';
        case UNSUPPORTED_VERSION = 'unsupported_version';
        case INCOMPATIBLE_INTENT = 'incompatible_intent';
        case PATH_BOUNDS = 'path_bounds';
        case INVALID_CHILD = 'invalid_child';
        case INVALID_DEFINITION = 'invalid_definition';
        case ENVIRONMENT_FAILURE = 'environment_failure';
        case PROVIDER_FAILURE = 'provider_failure';
        case INTERNAL_FAILURE = 'internal_failure';
    }

    final readonly class SetupDiagnostic implements \Serializable
    {
        public const int MAX_ID_BYTES = 64;
        public const int MAX_OCCURRENCE_SEGMENTS = 16;
        public const int MAX_ORDINAL = 65535;

        /** @var list<string> */
        public const array ALLOWED_FIELDS = [
            'id',
            'contract',
            'inputs',
            'parameters',
            'outputs',
            'steps',
            'target',
            'set',
            'at',
            'composition',
            'root',
            'targets',
            'limits',
            'protocolId',
            'revisionId',
            'maxSecurityTier',
            'networkSchema',
            'networks',
            'capabilities',
            'contracts',
            'projections',
            'flows',
            'routeSpecs',
            'requiredProviderContracts',
            'preludeLabel',
            'assemblyLimits',
            'providerBindings',
            'entries',
        ];

        /** @param ?list<string> $occurrencePath */
        private function __construct(
            public string $code,
            public ?string $compositionId,
            public ?string $field,
            public ?int $entryIndex,
            public ?int $duplicateEntryIndex,
            public ?int $stepOrdinal,
            public ?array $occurrencePath,
            public ?string $bindingSetId,
            public ?string $rootCompositionId,
        ) {}

        public static function create(
            #[\SensitiveParameter] mixed $code = 'invalid-definition',
            #[\SensitiveParameter] mixed $compositionId = null,
            #[\SensitiveParameter] mixed $field = null,
            #[\SensitiveParameter] mixed $entryIndex = null,
            #[\SensitiveParameter] mixed $duplicateEntryIndex = null,
            #[\SensitiveParameter] mixed $stepOrdinal = null,
            #[\SensitiveParameter] mixed $occurrencePath = null,
            #[\SensitiveParameter] mixed $bindingSetId = null,
            #[\SensitiveParameter] mixed $rootCompositionId = null,
        ): self {
            $safeCode = (is_string($code) && preg_match('/\A[a-z0-9._:-]{1,64}\z/', $code) === 1)
                ? ('' . $code)
                : 'invalid-definition';
            $safeField = (is_string($field) && in_array($field, self::ALLOWED_FIELDS, true))
                ? ('' . $field)
                : null;
            $safeEntry = (is_int($entryIndex) && $entryIndex >= 1 && $entryIndex <= self::MAX_ORDINAL)
                ? $entryIndex
                : null;
            $safeDupEntry = (is_int($duplicateEntryIndex) && $duplicateEntryIndex >= 1 && $duplicateEntryIndex <= self::MAX_ORDINAL)
                ? $duplicateEntryIndex
                : null;
            $safeStep = (is_int($stepOrdinal) && $stepOrdinal >= 1 && $stepOrdinal <= self::MAX_ORDINAL)
                ? $stepOrdinal
                : null;

            $safeOcc = null;
            if (
                is_array($occurrencePath)
                && array_is_list($occurrencePath)
                && $occurrencePath !== []
                && count($occurrencePath) <= self::MAX_OCCURRENCE_SEGMENTS
            ) {
                $cleanOcc = [];
                $allValid = true;
                foreach ($occurrencePath as $seg) {
                    $cleanSeg = self::sanitizeIdentifier($seg);
                    if ($cleanSeg === null) {
                        $allValid = false;
                        break;
                    }
                    $cleanOcc[] = $cleanSeg;
                }
                if ($allValid) {
                    $safeOcc = $cleanOcc;
                }
            }

            return new self(
                $safeCode,
                self::sanitizeIdentifier($compositionId),
                $safeField,
                $safeEntry,
                $safeDupEntry,
                $safeStep,
                $safeOcc,
                self::sanitizeIdentifier($bindingSetId),
                self::sanitizeIdentifier($rootCompositionId),
            );
        }

        private static function sanitizeIdentifier(#[\SensitiveParameter] mixed $val): ?string
        {
            if (!is_string($val) || $val === '' || strlen($val) > self::MAX_ID_BYTES) {
                return null;
            }
            return preg_match(IDENTIFIER_PATTERN, $val) === 1 ? ('' . $val) : null;
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('SetupDiagnostic cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('SetupDiagnostic cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('SetupDiagnostic cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('SetupDiagnostic cannot be unserialized.');
        }
    }

    final class PrimitivesException extends \RuntimeException implements \Serializable
    {
        public readonly FailureReason $reason;
        public readonly ?SetupDiagnostic $setupDiagnostic;

        public function __construct(
            FailureReason $reason,
            ?SetupDiagnostic $setupDiagnostic = null,
        ) {
            $this->reason = $reason;
            $this->setupDiagnostic = $reason === FailureReason::INVALID_DEFINITION ? $setupDiagnostic : null;
            parent::__construct($reason->value, 0, null);
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('PrimitivesException cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('PrimitivesException cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('PrimitivesException cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('PrimitivesException cannot be unserialized.');
        }
    }
}

// =============================================================================
// 2. Public Inspection Surface (Pure 2A DTOs): PayCryptoMe\Primitives\FreezeLab\Inspection
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Inspection {
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use const PayCryptoMe\FitnessLab\CandidateA\IDENTIFIER_PATTERN;

    final readonly class StepInspectionView implements \Serializable
    {
        public int $index;
        /** @var list<string> */
        public array $occurrencePath;
        public string $capability;
        public string $ownership;
        public string $securityTier;
        /** @var list<string> */
        public array $providerContracts;
        /** @var array<string, string> */
        public array $providerLabels;
        /** @var array<string, array<string, mixed>> */
        public array $inputs;
        /** @var array<string, array<string, mixed>> */
        public array $parameters;
        /** @var list<string> */
        public array $outputs;

        /**
         * @param list<string> $occurrencePath
         * @param list<string> $providerContracts
         * @param array<string, string> $providerLabels
         * @param array<string, array<string, mixed>> $inputs
         * @param array<string, array<string, mixed>> $parameters
         * @param list<string> $outputs
         */
        public function __construct(
            int $index,
            array $occurrencePath,
            string $capability,
            string $ownership,
            string $securityTier,
            array $providerContracts,
            array $providerLabels,
            array $inputs,
            array $parameters,
            array $outputs,
        ) {
            if (
                $index < 0
                || $occurrencePath === []
                || !array_is_list($occurrencePath)
                || preg_match(IDENTIFIER_PATTERN, $capability) !== 1
                || ($ownership !== 'owned' && $ownership !== 'delegated')
                || $securityTier !== 'PUBLIC_ONLY'
                || !array_is_list($providerContracts)
                || $outputs === []
                || !array_is_list($outputs)
            ) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }

            $cleanPath = [];
            foreach ($occurrencePath as $seg) {
                if (!is_string($seg) || preg_match(IDENTIFIER_PATTERN, $seg) !== 1) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $cleanPath[] = '' . $seg;
            }

            $cleanContracts = [];
            foreach ($providerContracts as $contract) {
                if (!is_string($contract) || $contract === '') {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $cleanContracts[] = '' . $contract;
            }

            $cleanLabels = [];
            foreach ($providerLabels as $contract => $label) {
                if (!is_string($contract) || $contract === '' || !is_string($label) || $label === '') {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $cleanLabels['' . $contract] = '' . $label;
            }

            $cleanOutputs = [];
            foreach ($outputs as $port) {
                if (!is_string($port) || preg_match(IDENTIFIER_PATTERN, $port) !== 1) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $cleanOutputs[] = '' . $port;
            }

            $this->index = $index;
            $this->occurrencePath = $cleanPath;
            $this->capability = '' . $capability;
            $this->ownership = '' . $ownership;
            $this->securityTier = 'PUBLIC_ONLY';
            $this->providerContracts = $cleanContracts;
            $this->providerLabels = $cleanLabels;
            $this->inputs = self::detachOriginMap($inputs);
            $this->parameters = self::detachOriginMap($parameters);
            $this->outputs = $cleanOutputs;
        }

        /**
         * @param array<int|string, mixed> $map
         * @return array<string, array<string, mixed>>
         */
        public static function detachOriginMap(array $map): array
        {
            $active = [];
            $clean = [];
            foreach ($map as $port => $desc) {
                if (!is_string($port) || preg_match(IDENTIFIER_PATTERN, $port) !== 1 || !is_array($desc) || $desc === []) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $ref = \ReflectionReference::fromArrayElement($map, $port);
                $rid = null;
                if ($ref !== null) {
                    $rid = $ref->getId();
                    $active[$rid] = true;
                }
                /** @var array<string, mixed> $detachedDesc */
                $detachedDesc = self::detachScalarTree($desc, $active, 0);
                if ($rid !== null) {
                    unset($active[$rid]);
                }
                $clean['' . $port] = $detachedDesc;
            }
            return $clean;
        }

        /**
         * @param array<string, true> $active
         */
        private static function detachScalarTree(mixed $node, array &$active, int $depth): mixed
        {
            if ($depth > 32) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            if (is_array($node)) {
                $copy = [];
                foreach ($node as $k => $v) {
                    $ref = \ReflectionReference::fromArrayElement($node, $k);
                    $rid = null;
                    if ($ref !== null) {
                        $rid = $ref->getId();
                        if (isset($active[$rid])) {
                            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                        }
                        $active[$rid] = true;
                    }
                    $cleanKey = is_string($k) ? ('' . $k) : $k;
                    $copy[$cleanKey] = self::detachScalarTree($v, $active, $depth + 1);
                    if ($rid !== null) {
                        unset($active[$rid]);
                    }
                }
                return $copy;
            }
            if (is_string($node)) {
                return '' . $node;
            }
            if (is_int($node) || is_bool($node) || $node === null) {
                return $node;
            }
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('StepInspectionView cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('StepInspectionView cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('StepInspectionView cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('StepInspectionView cannot be unserialized.');
        }
    }

    final readonly class RouteInspectionView implements \Serializable
    {
        public string $routeKey;
        public string $networkId;
        public string $policy;
        public string $bodyContract;
        public string $rootFlow;
        public int $stepCount;
        /** @var list<StepInspectionView> */
        public array $steps;
        /** @var array<string, array<string, mixed>> */
        public array $outputs;

        /**
         * @param list<StepInspectionView> $steps
         * @param array<string, array<string, mixed>> $outputs
         */
        public function __construct(
            string $routeKey,
            string $networkId,
            string $policy,
            string $bodyContract,
            string $rootFlow,
            int $stepCount,
            array $steps,
            array $outputs,
        ) {
            if (
                preg_match(IDENTIFIER_PATTERN, $networkId) !== 1
                || preg_match(IDENTIFIER_PATTERN, $policy) !== 1
                || $routeKey !== $networkId . '/' . $policy
                || preg_match(IDENTIFIER_PATTERN, $bodyContract) !== 1
                || preg_match(IDENTIFIER_PATTERN, $rootFlow) !== 1
                || $stepCount < 1
                || !array_is_list($steps)
                || $stepCount !== count($steps)
                || $outputs === []
            ) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }

            $cleanSteps = [];
            foreach ($steps as $idx => $step) {
                if (!$step instanceof StepInspectionView || $step->index !== $idx) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $cleanSteps[] = $step;
            }

            $this->routeKey = '' . $routeKey;
            $this->networkId = '' . $networkId;
            $this->policy = '' . $policy;
            $this->bodyContract = '' . $bodyContract;
            $this->rootFlow = '' . $rootFlow;
            $this->stepCount = $stepCount;
            $this->steps = $cleanSteps;
            $this->outputs = StepInspectionView::detachOriginMap($outputs);
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('RouteInspectionView cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('RouteInspectionView cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('RouteInspectionView cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('RouteInspectionView cannot be unserialized.');
        }
    }

    final readonly class AssemblyInspectionView implements \Serializable
    {
        public string $protocolId;
        public string $revisionId;
        public string $maxSecurityTier;
        public string $catalogueDigest;
        public string $preludeCapability;
        /** @var list<string> */
        public array $supportedRoutes;
        /** @var array<string, string> */
        public array $providerBindings;
        /** @var array<string, RouteInspectionView> */
        public array $routes;

        /**
         * @param list<string> $supportedRoutes
         * @param array<string, string> $providerBindings
         * @param array<string, RouteInspectionView> $routes
         */
        public function __construct(
            string $protocolId,
            string $revisionId,
            string $maxSecurityTier,
            string $catalogueDigest,
            string $preludeCapability,
            array $supportedRoutes,
            array $providerBindings,
            array $routes,
        ) {
            if (
                preg_match(IDENTIFIER_PATTERN, $protocolId) !== 1
                || preg_match(IDENTIFIER_PATTERN, $revisionId) !== 1
                || $maxSecurityTier !== 'PUBLIC_ONLY'
                || preg_match('/\A[0-9a-f]{64}\z/', $catalogueDigest) !== 1
                || preg_match(IDENTIFIER_PATTERN, $preludeCapability) !== 1
                || $supportedRoutes === []
                || !array_is_list($supportedRoutes)
                || $providerBindings === []
                || count($routes) !== count($supportedRoutes)
            ) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }

            $cleanSupported = [];
            $cleanRoutes = [];
            foreach ($supportedRoutes as $rk) {
                if (!is_string($rk) || $rk === '' || isset($cleanRoutes[$rk])) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $routeView = $routes[$rk] ?? null;
                if (!$routeView instanceof RouteInspectionView || $routeView->routeKey !== $rk) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $cleanKey = '' . $rk;
                $cleanSupported[] = $cleanKey;
                $cleanRoutes[$cleanKey] = $routeView;
            }

            $cleanBindings = [];
            foreach ($providerBindings as $contract => $label) {
                if (!is_string($contract) || $contract === '' || !is_string($label) || $label === '') {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $cleanBindings['' . $contract] = '' . $label;
            }

            $this->protocolId = '' . $protocolId;
            $this->revisionId = '' . $revisionId;
            $this->maxSecurityTier = 'PUBLIC_ONLY';
            $this->catalogueDigest = '' . $catalogueDigest;
            $this->preludeCapability = '' . $preludeCapability;
            $this->supportedRoutes = $cleanSupported;
            $this->providerBindings = $cleanBindings;
            $this->routes = $cleanRoutes;
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('AssemblyInspectionView cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('AssemblyInspectionView cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('AssemblyInspectionView cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('AssemblyInspectionView cannot be unserialized.');
        }
    }
}

// =============================================================================
// 3. Public Provider Surface (2A): PayCryptoMe\Primitives\FreezeLab\Provider
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Provider {
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Runtime\PhpRuntimeEnvironmentCheck;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Runtime\PhpRuntimeHmacSha512;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Runtime\PhpRuntimeRipemd160;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Runtime\PhpRuntimeSha256;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Simplito\SimplitoSecp256k1Adapter;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Tuupola\TuupolaBase58CheckAdapter;

    interface Sha256
    {
        public function hash(#[\SensitiveParameter] mixed $bytes): string;
    }

    interface Ripemd160
    {
        public function hash(#[\SensitiveParameter] mixed $bytes): string;
    }

    interface HmacSha512
    {
        public function mac(#[\SensitiveParameter] mixed $key, #[\SensitiveParameter] mixed $data): string;
    }

    interface Secp256k1PointOperations
    {
        public function admit(#[\SensitiveParameter] mixed $compressedPublicKey): string;

        public function addScalar(
            #[\SensitiveParameter] mixed $compressedPublicKey,
            #[\SensitiveParameter] mixed $tweak,
        ): PointAdditionOutcome;
    }

    interface Base58Check
    {
        public function decode(#[\SensitiveParameter] mixed $text): string;

        public function encode(#[\SensitiveParameter] mixed $payload): string;
    }

    interface SegwitV0KeyHashEncoder
    {
        public function encode(mixed $hrp, #[\SensitiveParameter] mixed $program): string;
    }

    final readonly class PointAdditionOutcome implements \Serializable
    {
        private function __construct(
            private bool $infinity,
            #[\SensitiveParameter] private ?string $compressedPublicKey,
        ) {}

        public static function finite(#[\SensitiveParameter] mixed $compressedPublicKey): self
        {
            if (
                !is_string($compressedPublicKey)
                || strlen($compressedPublicKey) !== 33
                || ($compressedPublicKey[0] !== "\x02" && $compressedPublicKey[0] !== "\x03")
            ) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            return new self(false, '' . $compressedPublicKey);
        }

        public static function infinity(): self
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
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            return $this->compressedPublicKey;
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('PointAdditionOutcome cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('PointAdditionOutcome cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('PointAdditionOutcome cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('PointAdditionOutcome cannot be unserialized.');
        }
    }

    final readonly class BitcoinProviders implements \Serializable
    {
        private function __construct(
            private Sha256 $sha256,
            private Ripemd160 $ripemd160,
            private HmacSha512 $hmacSha512,
            private Secp256k1PointOperations $secp256k1,
            private Base58Check $base58Check,
            private ?SegwitV0KeyHashEncoder $segwitV0KeyHashEncoder,
        ) {}

        public static function default(): self
        {
            PhpRuntimeEnvironmentCheck::verifyDefaultM06();
            return new self(
                new PhpRuntimeSha256(),
                new PhpRuntimeRipemd160(),
                new PhpRuntimeHmacSha512(),
                new SimplitoSecp256k1Adapter(),
                new TuupolaBase58CheckAdapter(),
                null,
            );
        }

        public static function explicit(
            Sha256 $sha256,
            Ripemd160 $ripemd160,
            HmacSha512 $hmacSha512,
            Secp256k1PointOperations $secp256k1,
            Base58Check $base58Check,
        ): self {
            return new self($sha256, $ripemd160, $hmacSha512, $secp256k1, $base58Check, null);
        }

        public function withSha256(Sha256 $provider): self
        {
            return new self(
                $provider,
                $this->ripemd160,
                $this->hmacSha512,
                $this->secp256k1,
                $this->base58Check,
                $this->segwitV0KeyHashEncoder,
            );
        }

        public function withRipemd160(Ripemd160 $provider): self
        {
            return new self(
                $this->sha256,
                $provider,
                $this->hmacSha512,
                $this->secp256k1,
                $this->base58Check,
                $this->segwitV0KeyHashEncoder,
            );
        }

        public function withHmacSha512(HmacSha512 $provider): self
        {
            return new self(
                $this->sha256,
                $this->ripemd160,
                $provider,
                $this->secp256k1,
                $this->base58Check,
                $this->segwitV0KeyHashEncoder,
            );
        }

        public function withSecp256k1(Secp256k1PointOperations $provider): self
        {
            return new self(
                $this->sha256,
                $this->ripemd160,
                $this->hmacSha512,
                $provider,
                $this->base58Check,
                $this->segwitV0KeyHashEncoder,
            );
        }

        public function withBase58Check(Base58Check $provider): self
        {
            return new self(
                $this->sha256,
                $this->ripemd160,
                $this->hmacSha512,
                $this->secp256k1,
                $provider,
                $this->segwitV0KeyHashEncoder,
            );
        }

        public function withSegwitV0KeyHashEncoder(SegwitV0KeyHashEncoder $provider): self
        {
            return new self(
                $this->sha256,
                $this->ripemd160,
                $this->hmacSha512,
                $this->secp256k1,
                $this->base58Check,
                $provider,
            );
        }

        public function sha256(): Sha256
        {
            return $this->sha256;
        }

        public function ripemd160(): Ripemd160
        {
            return $this->ripemd160;
        }

        public function hmacSha512(): HmacSha512
        {
            return $this->hmacSha512;
        }

        public function secp256k1(): Secp256k1PointOperations
        {
            return $this->secp256k1;
        }

        public function base58Check(): Base58Check
        {
            return $this->base58Check;
        }

        public function segwitV0KeyHashEncoder(): ?SegwitV0KeyHashEncoder
        {
            return $this->segwitV0KeyHashEncoder;
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('BitcoinProviders cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('BitcoinProviders cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('BitcoinProviders cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('BitcoinProviders cannot be unserialized.');
        }
    }
}

// =============================================================================
// 4. Public Bitcoin Address Surface: PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address {
    use PayCryptoMe\FitnessLab\CandidateA\CoreException;
    use PayCryptoMe\FitnessLab\CandidateA\CoreFailureReason;
    use PayCryptoMe\FitnessLab\CandidateA\ProtocolAssembly;
    use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
    use PayCryptoMe\FitnessLab\CandidateA\ProtocolPack;
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use PayCryptoMe\Primitives\FreezeLab\Failure\SetupDiagnostic;
    use PayCryptoMe\Primitives\FreezeLab\Inspection\AssemblyInspectionView;
    use PayCryptoMe\Primitives\FreezeLab\Inspection\RouteInspectionView;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Bitcoin\BitcoinInspectionMapper;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Bitcoin\BitcoinPackBuilder;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Shared\CoreProviderBridge;
    use PayCryptoMe\Primitives\FreezeLab\Provider\BitcoinProviders;
    use const PayCryptoMe\FitnessLab\CandidateA\IDENTIFIER_PATTERN;

    final class AddressPolicy
    {
        public const string P2PKH = 'p2pkh';
        public const string P2SH_P2WPKH = 'p2sh-p2wpkh';
        public const string P2WPKH = 'p2wpkh';

        /** @var list<string> */
        public const array ALL = [self::P2PKH, self::P2SH_P2WPKH, self::P2WPKH];

        private function __construct() {}
    }

    final readonly class NetworkDefinition implements \Serializable
    {
        /** @var list<array{0: string, 1: string}> */
        private array $publicVersionsHex;
        /** @var array<string, string> */
        private array $policyToVersionBytes;
        /** @var array<string, string> */
        private array $versionBytesToPolicy;

        /**
         * @param list<array{0: string, 1: string}> $publicVersionsHex
         * @param array<string, string> $policyToVersionBytes
         * @param array<string, string> $versionBytesToPolicy
         */
        private function __construct(
            public string $identifier,
            public string $p2pkhVersionHex,
            public string $p2shVersionHex,
            public string $segwitHrp,
            array $publicVersionsHex,
            array $policyToVersionBytes,
            array $versionBytesToPolicy,
        ) {
            $this->publicVersionsHex = $publicVersionsHex;
            $this->policyToVersionBytes = $policyToVersionBytes;
            $this->versionBytesToPolicy = $versionBytesToPolicy;
        }

        public static function fromEntries(mixed $entries): self
        {
            if (!is_array($entries) || $entries === [] || !array_is_list($entries)) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'entries-not-list', field: 'entries'),
                );
            }

            $allowedKeys = [
                'identifier' => true,
                'p2pkhVersion' => true,
                'p2shVersion' => true,
                'segwitHrp' => true,
                'publicVersions' => true,
            ];
            /** @var array<string, int> $seenOrdinals */
            $seenOrdinals = [];
            /** @var array<string, mixed> $fields */
            $fields = [];

            foreach ($entries as $idx => $pair) {
                $ordinal = $idx + 1;
                if (!is_array($pair) || !array_is_list($pair) || count($pair) !== 2 || !is_string($pair[0])) {
                    throw new PrimitivesException(
                        FailureReason::INVALID_DEFINITION,
                        SetupDiagnostic::create(code: 'malformed-entry-pair', field: 'entries', entryIndex: $ordinal),
                    );
                }
                $key = $pair[0];
                if (!isset($allowedKeys[$key])) {
                    throw new PrimitivesException(
                        FailureReason::INVALID_DEFINITION,
                        SetupDiagnostic::create(code: 'unknown-network-field', field: 'entries', entryIndex: $ordinal),
                    );
                }
                if (isset($seenOrdinals[$key])) {
                    throw new PrimitivesException(
                        FailureReason::INVALID_DEFINITION,
                        SetupDiagnostic::create(
                            code: 'duplicate-network-field',
                            field: 'entries',
                            entryIndex: $seenOrdinals[$key],
                            duplicateEntryIndex: $ordinal,
                        ),
                    );
                }
                $seenOrdinals[$key] = $ordinal;
                $fields[$key] = $pair[1];
            }

            if (count($seenOrdinals) !== count($allowedKeys)) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'missing-network-field', field: 'entries'),
                );
            }

            $rawId = $fields['identifier'];
            if (!is_string($rawId) || $rawId === '' || strlen($rawId) > 64 || preg_match(IDENTIFIER_PATTERN, $rawId) !== 1) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(
                        code: 'invalid-network-identifier',
                        field: 'entries',
                        entryIndex: $seenOrdinals['identifier'],
                    ),
                );
            }
            $identifier = '' . $rawId;

            $rawP2pkh = $fields['p2pkhVersion'];
            if (!is_string($rawP2pkh) || preg_match('/\A[0-9a-f]{2}\z/', $rawP2pkh) !== 1) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(
                        code: 'invalid-p2pkh-version',
                        field: 'entries',
                        entryIndex: $seenOrdinals['p2pkhVersion'],
                    ),
                );
            }
            $p2pkhHex = '' . $rawP2pkh;

            $rawP2sh = $fields['p2shVersion'];
            if (!is_string($rawP2sh) || preg_match('/\A[0-9a-f]{2}\z/', $rawP2sh) !== 1) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(
                        code: 'invalid-p2sh-version',
                        field: 'entries',
                        entryIndex: $seenOrdinals['p2shVersion'],
                    ),
                );
            }
            $p2shHex = '' . $rawP2sh;

            $rawHrp = $fields['segwitHrp'];
            if (!is_string($rawHrp) || preg_match('/\A[a-z0-9]{1,83}\z/', $rawHrp) !== 1) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(
                        code: 'invalid-segwit-hrp',
                        field: 'entries',
                        entryIndex: $seenOrdinals['segwitHrp'],
                    ),
                );
            }
            $segwitHrp = '' . $rawHrp;

            $rawVersions = $fields['publicVersions'];
            $pvOrdinal = $seenOrdinals['publicVersions'];
            if (
                !is_array($rawVersions)
                || !array_is_list($rawVersions)
                || count($rawVersions) !== count(AddressPolicy::ALL)
            ) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'invalid-public-versions', field: 'entries', entryIndex: $pvOrdinal),
                );
            }

            /** @var list<array{0: string, 1: string}> $versionPairs */
            $versionPairs = [];
            /** @var array<string, string> $policyToBytes */
            $policyToBytes = [];
            /** @var array<string, string> $bytesToPolicy */
            $bytesToPolicy = [];

            foreach ($rawVersions as $row) {
                if (!is_array($row) || !array_is_list($row) || count($row) !== 2 || !is_string($row[0]) || !is_string($row[1])) {
                    throw new PrimitivesException(
                        FailureReason::INVALID_DEFINITION,
                        SetupDiagnostic::create(code: 'malformed-public-version-pair', field: 'entries', entryIndex: $pvOrdinal),
                    );
                }
                $verHex = '' . $row[0];
                $policy = '' . $row[1];
                if (preg_match('/\A[0-9a-f]{8}\z/', $verHex) !== 1 || !in_array($policy, AddressPolicy::ALL, true)) {
                    throw new PrimitivesException(
                        FailureReason::INVALID_DEFINITION,
                        SetupDiagnostic::create(code: 'invalid-public-version-entry', field: 'entries', entryIndex: $pvOrdinal),
                    );
                }
                $verBytes = hex2bin($verHex);
                if (!is_string($verBytes) || strlen($verBytes) !== 4) {
                    throw new PrimitivesException(
                        FailureReason::INVALID_DEFINITION,
                        SetupDiagnostic::create(code: 'invalid-public-version-entry', field: 'entries', entryIndex: $pvOrdinal),
                    );
                }
                // Keying on 4 raw binary bytes avoids PHP numeric-string array-key coercion on all-decimal hex (e.g. '12345678').
                if (isset($policyToBytes[$policy]) || isset($bytesToPolicy[$verBytes])) {
                    throw new PrimitivesException(
                        FailureReason::INVALID_DEFINITION,
                        SetupDiagnostic::create(code: 'duplicate-public-version-mapping', field: 'entries', entryIndex: $pvOrdinal),
                    );
                }
                $policyToBytes[$policy] = $verBytes;
                $bytesToPolicy[$verBytes] = $policy;
                $versionPairs[] = [$verHex, $policy];
            }

            usort(
                $versionPairs,
                static fn (array $a, array $b): int => strcmp($a[0], $b[0]),
            );

            return new self(
                $identifier,
                $p2pkhHex,
                $p2shHex,
                $segwitHrp,
                $versionPairs,
                $policyToBytes,
                $bytesToPolicy,
            );
        }

        public function p2pkhVersionBytes(): string
        {
            $bin = hex2bin($this->p2pkhVersionHex);
            if (!is_string($bin) || strlen($bin) !== 1) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            return $bin;
        }

        public function p2shVersionBytes(): string
        {
            $bin = hex2bin($this->p2shVersionHex);
            if (!is_string($bin) || strlen($bin) !== 1) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            return $bin;
        }

        public function publicVersionBytesForPolicy(mixed $policy): ?string
        {
            if (!is_string($policy) || $policy === '') {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            return $this->policyToVersionBytes[$policy] ?? null;
        }

        public function policyForPublicVersionBytes(mixed $versionBytes): ?string
        {
            if (!is_string($versionBytes) || strlen($versionBytes) !== 4) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            return $this->versionBytesToPolicy[$versionBytes] ?? null;
        }

        /** @return list<array{0: string, 1: string}> */
        public function publicVersionsHex(): array
        {
            $detached = [];
            foreach ($this->publicVersionsHex as $pair) {
                $detached[] = ['' . $pair[0], '' . $pair[1]];
            }
            return $detached;
        }

        public function semanticallyEquals(self $other): bool
        {
            return $this->identifier === $other->identifier
                && $this->p2pkhVersionHex === $other->p2pkhVersionHex
                && $this->p2shVersionHex === $other->p2shVersionHex
                && $this->segwitHrp === $other->segwitHrp
                && $this->publicVersionsHex === $other->publicVersionsHex;
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('NetworkDefinition cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('NetworkDefinition cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('NetworkDefinition cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('NetworkDefinition cannot be unserialized.');
        }
    }

    final readonly class NetworkDefinitions implements \Serializable
    {
        /** @var array<string, NetworkDefinition> */
        private array $byId;

        /** @param array<string, NetworkDefinition> $byId */
        private function __construct(array $byId)
        {
            $this->byId = $byId;
        }

        public static function shipped(): self
        {
            $mainnet = NetworkDefinition::fromEntries([
                ['identifier', 'mainnet'],
                ['p2pkhVersion', '00'],
                ['p2shVersion', '05'],
                ['segwitHrp', 'bc'],
                ['publicVersions', [
                    ['0488b21e', AddressPolicy::P2PKH],
                    ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
                    ['04b24746', AddressPolicy::P2WPKH],
                ]],
            ]);
            $testnet = NetworkDefinition::fromEntries([
                ['identifier', 'testnet'],
                ['p2pkhVersion', '6f'],
                ['p2shVersion', 'c4'],
                ['segwitHrp', 'tb'],
                ['publicVersions', [
                    ['043587cf', AddressPolicy::P2PKH],
                    ['044a5262', AddressPolicy::P2SH_P2WPKH],
                    ['045f1cf6', AddressPolicy::P2WPKH],
                ]],
            ]);
            return new self([
                'mainnet' => $mainnet,
                'testnet' => $testnet,
            ]);
        }

        public function get(mixed $identifier): NetworkDefinition
        {
            if (!is_string($identifier) || $identifier === '') {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            return $this->byId[$identifier]
                ?? throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
        }

        public function resolveEquivalent(mixed $network): NetworkDefinition
        {
            if (!$network instanceof NetworkDefinition) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            $shipped = $this->byId[$network->identifier]
                ?? throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
            if ($shipped !== $network && !$shipped->semanticallyEquals($network)) {
                throw new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    SetupDiagnostic::create(code: 'conflicting-network-definition', field: 'networks'),
                );
            }
            return $shipped;
        }

        /** @return list<string> */
        public function identifiers(): array
        {
            $ids = [];
            foreach ($this->byId as $id => $_) {
                $ids[] = '' . $id;
            }
            return $ids;
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('NetworkDefinitions cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('NetworkDefinitions cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('NetworkDefinitions cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('NetworkDefinitions cannot be unserialized.');
        }
    }

    final readonly class PublicAddressResult implements \Serializable
    {
        /** @var list<int> */
        public array $relativePath;

        /**
         * @param list<int> $relativePath
         */
        public function __construct(
            public string $address,
            public string $networkId,
            public string $policy,
            array $relativePath,
        ) {
            if (
                $address === ''
                || strlen($address) > 160
                || preg_match('/\A[\x21-\x7e]+\z/', $address) !== 1
                || $networkId === ''
                || strlen($networkId) > 64
                || preg_match(IDENTIFIER_PATTERN, $networkId) !== 1
                || !in_array($policy, AddressPolicy::ALL, true)
                || $relativePath === []
                || count($relativePath) > 255
                || !array_is_list($relativePath)
            ) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanPath = [];
            foreach (array_values($relativePath) as $coord) {
                if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $cleanPath[] = $coord;
            }
            $this->relativePath = $cleanPath;
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('PublicAddressResult cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('PublicAddressResult cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('PublicAddressResult cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('PublicAddressResult cannot be unserialized.');
        }
    }

    final readonly class DerivePublicAddress implements \Serializable
    {
        /**
         * @param array<string, ProtocolNetworkDefinition> $boundNetworks
         * @param array<string, true> $activeRoutes
         */
        private function __construct(
            private ProtocolAssembly $assembly,
            private NetworkDefinitions $networks,
            private array $boundNetworks,
            private array $activeRoutes,
        ) {}

        public static function default(): self
        {
            return self::withProviders(BitcoinProviders::default());
        }

        public static function withProviders(BitcoinProviders $providers): self
        {
            return self::fromPack(BitcoinPackBuilder::buildBitcoinM06P2pkhPack(), $providers);
        }

        private static function fromPack(ProtocolPack $pack, BitcoinProviders $providers): self
        {
            try {
                $wiring = CoreProviderBridge::buildWiring(
                    $providers->sha256(),
                    $providers->ripemd160(),
                    $providers->hmacSha512(),
                    $providers->secp256k1(),
                    $providers->base58Check(),
                    $providers->segwitV0KeyHashEncoder(),
                );
                $assembly = ProtocolAssembly::fromPack($pack, $wiring);
            } catch (PrimitivesException $e) {
                throw $e;
            } catch (CoreException $e) {
                throw self::translateCoreException($e);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }

            $boundNetworks = [];
            foreach ($pack->networks as $net) {
                $boundNetworks[$net->identifier] = $net;
            }
            $activeRoutes = [];
            foreach ($assembly->supportedRoutes() as $rk) {
                $activeRoutes[$rk] = true;
            }

            return new self(
                $assembly,
                NetworkDefinitions::shipped(),
                $boundNetworks,
                $activeRoutes,
            );
        }

        public function derive(
            #[\SensitiveParameter] mixed $extendedPublicKey,
            #[\SensitiveParameter] mixed $relativePath,
            NetworkDefinition $network,
            mixed $policy,
        ): PublicAddressResult {
            // Stage 1: Shipped network equivalence (UNSUPPORTED_INTENT / INVALID_DEFINITION).
            $shippedNetwork = $this->networks->resolveEquivalent($network);

            // Stage 2: $relativePath shape & bounds (MALFORMED_INPUT on wrong type; PATH_BOUNDS on list/255/element bounds).
            if (!is_array($relativePath)) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if ($relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
                throw new PrimitivesException(FailureReason::PATH_BOUNDS);
            }
            $ownedPath = [];
            foreach ($relativePath as $coord) {
                if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                    throw new PrimitivesException(FailureReason::PATH_BOUNDS);
                }
                $ownedPath[] = $coord;
            }

            // Stage 3: $policy raw type & global allowlist AddressPolicy::ALL.
            if (!is_string($policy) || $policy === '') {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if (!in_array($policy, AddressPolicy::ALL, true)) {
                throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
            }

            // Stage 4: $extendedPublicKey shape (non-empty printable non-whitespace ASCII \x21-\x7e, 1..160 bytes).
            if (
                !is_string($extendedPublicKey)
                || $extendedPublicKey === ''
                || strlen($extendedPublicKey) > 160
                || preg_match('/\A[\x21-\x7e]+\z/', $extendedPublicKey) !== 1
            ) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }

            // Stage 4b: Active route check in release profile BEFORE Base58Check decode.
            $routeKey = $shippedNetwork->identifier . '/' . $policy;
            if (!isset($this->activeRoutes[$routeKey])) {
                throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
            }

            $protocolNet = $this->boundNetworks[$shippedNetwork->identifier]
                ?? throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);

            // Stages 5 -> 11 execute through the real Candidate A ProtocolAssembly.
            try {
                $result = $this->assembly->execute(
                    $protocolNet,
                    $policy,
                    [
                        'extendedPublicKey' => '' . $extendedPublicKey,
                        'relativePath' => $ownedPath,
                    ],
                );
            } catch (PrimitivesException $e) {
                throw $e;
            } catch (CoreException $e) {
                throw self::translateCoreException($e);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }

            if (!$result instanceof PublicAddressResult) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            return $result;
        }

        public function inspect(): AssemblyInspectionView
        {
            try {
                return BitcoinInspectionMapper::mapAssembly($this->assembly->inspect());
            } catch (PrimitivesException $e) {
                throw $e;
            } catch (CoreException $e) {
                throw self::translateCoreException($e);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
        }

        public function inspectRoute(NetworkDefinition $network, mixed $policy): RouteInspectionView
        {
            // Stage 1: Shipped network equivalence.
            $shippedNetwork = $this->networks->resolveEquivalent($network);

            // Stage 3: $policy raw type & global allowlist AddressPolicy::ALL.
            if (!is_string($policy) || $policy === '') {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if (!in_array($policy, AddressPolicy::ALL, true)) {
                throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
            }

            // Stage 4b: Active route check in release profile.
            $routeKey = $shippedNetwork->identifier . '/' . $policy;
            if (!isset($this->activeRoutes[$routeKey])) {
                throw new PrimitivesException(FailureReason::UNSUPPORTED_INTENT);
            }

            try {
                return BitcoinInspectionMapper::mapRoute($this->assembly->inspectRoute($routeKey));
            } catch (PrimitivesException $e) {
                throw $e;
            } catch (CoreException $e) {
                throw self::translateCoreException($e);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
        }

        private static function translateCoreException(CoreException $e): PrimitivesException
        {
            return match ($e->reason) {
                CoreFailureReason::MALFORMED_INPUT => new PrimitivesException(FailureReason::MALFORMED_INPUT),
                CoreFailureReason::UNSUPPORTED_INTENT => $e->detailCode === 'unsupported-version'
                    ? new PrimitivesException(FailureReason::UNSUPPORTED_VERSION)
                    : new PrimitivesException(FailureReason::UNSUPPORTED_INTENT),
                CoreFailureReason::INCOMPATIBLE_INTENT => new PrimitivesException(FailureReason::INCOMPATIBLE_INTENT),
                CoreFailureReason::BOUNDS_EXCEEDED => new PrimitivesException(FailureReason::PATH_BOUNDS),
                CoreFailureReason::DERIVATION_REJECTED => new PrimitivesException(FailureReason::INVALID_CHILD),
                CoreFailureReason::INVALID_DEFINITION => new PrimitivesException(
                    FailureReason::INVALID_DEFINITION,
                    self::translateSetupDiagnostic($e),
                ),
                CoreFailureReason::ENVIRONMENT_FAILURE => new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE),
                CoreFailureReason::PROVIDER_FAILURE => new PrimitivesException(FailureReason::PROVIDER_FAILURE),
                CoreFailureReason::INTERNAL_FAILURE => new PrimitivesException(FailureReason::INTERNAL_FAILURE),
            };
        }

        private static function translateSetupDiagnostic(CoreException $e): SetupDiagnostic
        {
            $d = $e->setupDiagnostic;
            if ($d === null) {
                return SetupDiagnostic::create(code: $e->detailCode ?? 'invalid-definition');
            }
            return SetupDiagnostic::create(
                code: $d->code,
                compositionId: $d->compositionId,
                field: $d->field,
                entryIndex: $d->entryIndex,
                duplicateEntryIndex: $d->duplicateEntryIndex,
                stepOrdinal: $d->stepOrdinal,
                occurrencePath: $d->occurrencePath,
                bindingSetId: $d->bindingSetId,
                rootCompositionId: $d->rootCompositionId,
            );
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('DerivePublicAddress cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('DerivePublicAddress cannot be unserialized.');
        }

        public function serialize(): ?string
        {
            throw new \BadMethodCallException('DerivePublicAddress cannot be serialized.');
        }

        public function unserialize(string $data): void
        {
            throw new \BadMethodCallException('DerivePublicAddress cannot be unserialized.');
        }
    }
}

// =============================================================================
// 5. Standard-Neutral Shared Internal Layer (ZERO Bitcoin* symbols!):
//    PayCryptoMe\Primitives\FreezeLab\Internal\Shared
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Internal\Shared {
    use PayCryptoMe\FitnessLab\CandidateA\CapabilityDescriptor;
    use PayCryptoMe\FitnessLab\CandidateA\CoreException;
    use PayCryptoMe\FitnessLab\CandidateA\CoreFailureReason;
    use PayCryptoMe\FitnessLab\CandidateA\FieldProjectable;
    use PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring;
    use PayCryptoMe\FitnessLab\CandidateA\LineageFact;
    use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
    use PayCryptoMe\FitnessLab\CandidateA\ProviderBoundary;
    use PayCryptoMe\FitnessLab\CandidateA\ProviderBoundaryKind;
    use PayCryptoMe\FitnessLab\CandidateA\RouteRuntimeContext;
    use PayCryptoMe\FitnessLab\CandidateA\SecurityTier;
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Base58Check;
    use PayCryptoMe\Primitives\FreezeLab\Provider\HmacSha512;
    use PayCryptoMe\Primitives\FreezeLab\Provider\PointAdditionOutcome;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Ripemd160;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Secp256k1PointOperations;
    use PayCryptoMe\Primitives\FreezeLab\Provider\SegwitV0KeyHashEncoder;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Sha256;
    use function PayCryptoMe\FitnessLab\CandidateA\mergeNetworkOrigins;
    use function PayCryptoMe\FitnessLab\CandidateA\mergeSourceOrigins;
    use function PayCryptoMe\FitnessLab\CandidateA\providerLabel;

    const SECP256K1_N_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x41";

    final class CoreProviderBridge
    {
        public const array M06_CONTRACTS = [
            'sha256' => Sha256::class,
            'ripemd160' => Ripemd160::class,
            'hmac-sha512' => HmacSha512::class,
            'secp256k1-point-ops' => Secp256k1PointOperations::class,
            'base58check' => Base58Check::class,
        ];

        public const array M07_CONTRACTS = [
            'sha256' => Sha256::class,
            'ripemd160' => Ripemd160::class,
            'hmac-sha512' => HmacSha512::class,
            'secp256k1-point-ops' => Secp256k1PointOperations::class,
            'base58check' => Base58Check::class,
            'segwit-v0-keyhash-encoder' => SegwitV0KeyHashEncoder::class,
        ];

        private function __construct() {}

        public static function buildWiring(
            Sha256 $sha256,
            Ripemd160 $ripemd160,
            HmacSha512 $hmacSha512,
            Secp256k1PointOperations $secp256k1,
            Base58Check $base58Check,
            ?SegwitV0KeyHashEncoder $segwitV0KeyHashEncoder,
        ): GenericProviderWiring {
            $map = [
                'sha256' => new BridgedSha256($sha256),
                'ripemd160' => new BridgedRipemd160($ripemd160),
                'hmac-sha512' => new BridgedHmacSha512($hmacSha512),
                'secp256k1-point-ops' => new BridgedSecp256k1($secp256k1),
                'base58check' => new BridgedBase58Check($base58Check),
            ];
            $contracts = self::M06_CONTRACTS;
            if ($segwitV0KeyHashEncoder !== null) {
                $map['segwit-v0-keyhash-encoder'] = new BridgedSegwitV0Encoder($segwitV0KeyHashEncoder);
                $contracts = self::M07_CONTRACTS;
            }
            return GenericProviderWiring::fromMap($map, $contracts);
        }

        /**
         * Translates PrimitivesException -> CoreException inside ProviderBoundary::call closures (G11)
         * so INPUT_ADMITTING preserves MALFORMED_INPUT while INTERNAL_STAGE remaps unexpected
         * MALFORMED_INPUT to PROVIDER_FAILURE.
         *
         * @template T
         * @param callable(): T $call
         * @return T
         */
        public static function invoke(#[\SensitiveParameter] callable $call): mixed
        {
            try {
                return $call();
            } catch (PrimitivesException $e) {
                throw new CoreException(self::mapReasonToCore($e->reason));
            }
        }

        private static function mapReasonToCore(FailureReason $reason): CoreFailureReason
        {
            return match ($reason) {
                FailureReason::MALFORMED_INPUT => CoreFailureReason::MALFORMED_INPUT,
                FailureReason::UNSUPPORTED_INTENT,
                FailureReason::UNSUPPORTED_VERSION => CoreFailureReason::UNSUPPORTED_INTENT,
                FailureReason::INCOMPATIBLE_INTENT => CoreFailureReason::INCOMPATIBLE_INTENT,
                FailureReason::PATH_BOUNDS => CoreFailureReason::BOUNDS_EXCEEDED,
                FailureReason::INVALID_CHILD => CoreFailureReason::DERIVATION_REJECTED,
                FailureReason::INVALID_DEFINITION => CoreFailureReason::INVALID_DEFINITION,
                FailureReason::ENVIRONMENT_FAILURE => CoreFailureReason::ENVIRONMENT_FAILURE,
                FailureReason::PROVIDER_FAILURE => CoreFailureReason::PROVIDER_FAILURE,
                FailureReason::INTERNAL_FAILURE => CoreFailureReason::INTERNAL_FAILURE,
            };
        }
    }

    final readonly class BridgedSha256 implements Sha256
    {
        public string $label;

        public function __construct(private Sha256 $inner)
        {
            $this->label = providerLabel($inner);
        }

        public function hash(#[\SensitiveParameter] mixed $bytes): string
        {
            $inner = $this->inner;
            return CoreProviderBridge::invoke(static fn (): string => $inner->hash($bytes));
        }
    }

    final readonly class BridgedRipemd160 implements Ripemd160
    {
        public string $label;

        public function __construct(private Ripemd160 $inner)
        {
            $this->label = providerLabel($inner);
        }

        public function hash(#[\SensitiveParameter] mixed $bytes): string
        {
            $inner = $this->inner;
            return CoreProviderBridge::invoke(static fn (): string => $inner->hash($bytes));
        }
    }

    final readonly class BridgedHmacSha512 implements HmacSha512
    {
        public string $label;

        public function __construct(private HmacSha512 $inner)
        {
            $this->label = providerLabel($inner);
        }

        public function mac(#[\SensitiveParameter] mixed $key, #[\SensitiveParameter] mixed $data): string
        {
            $inner = $this->inner;
            return CoreProviderBridge::invoke(static fn (): string => $inner->mac($key, $data));
        }
    }

    final readonly class BridgedSecp256k1 implements Secp256k1PointOperations
    {
        public string $label;

        public function __construct(private Secp256k1PointOperations $inner)
        {
            $this->label = providerLabel($inner);
        }

        public function admit(#[\SensitiveParameter] mixed $compressedPublicKey): string
        {
            $inner = $this->inner;
            return CoreProviderBridge::invoke(static fn (): string => $inner->admit($compressedPublicKey));
        }

        public function addScalar(
            #[\SensitiveParameter] mixed $compressedPublicKey,
            #[\SensitiveParameter] mixed $tweak,
        ): PointAdditionOutcome {
            $inner = $this->inner;
            return CoreProviderBridge::invoke(
                static fn (): PointAdditionOutcome => $inner->addScalar($compressedPublicKey, $tweak),
            );
        }
    }

    final readonly class BridgedBase58Check implements Base58Check
    {
        public string $label;

        public function __construct(private Base58Check $inner)
        {
            $this->label = providerLabel($inner);
        }

        public function decode(#[\SensitiveParameter] mixed $text): string
        {
            $inner = $this->inner;
            return CoreProviderBridge::invoke(static fn (): string => $inner->decode($text));
        }

        public function encode(#[\SensitiveParameter] mixed $payload): string
        {
            $inner = $this->inner;
            return CoreProviderBridge::invoke(static fn (): string => $inner->encode($payload));
        }
    }

    final readonly class BridgedSegwitV0Encoder implements SegwitV0KeyHashEncoder
    {
        public string $label;

        public function __construct(private SegwitV0KeyHashEncoder $inner)
        {
            $this->label = providerLabel($inner);
        }

        public function encode(mixed $hrp, #[\SensitiveParameter] mixed $program): string
        {
            $inner = $this->inner;
            return CoreProviderBridge::invoke(static fn (): string => $inner->encode($hrp, $program));
        }
    }

    final readonly class ExtendedPublicKeyRequest implements FieldProjectable
    {
        public string $networkId;
        public string $policy;
        public string $extendedPublicKey;
        /** @var non-empty-list<int> */
        public array $relativePath;

        public function __construct(
            #[\SensitiveParameter] mixed $networkId,
            #[\SensitiveParameter] mixed $policy,
            #[\SensitiveParameter] mixed $extendedPublicKey,
            #[\SensitiveParameter] mixed $relativePath,
        ) {
            if (
                !is_string($networkId) || $networkId === ''
                || !is_string($policy) || $policy === ''
                || !is_string($extendedPublicKey) || $extendedPublicKey === ''
            ) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-admitted-request');
            }
            if (!is_array($relativePath)) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-relative-path-type');
            }
            if ($relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
                throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
            }
            $ownedPath = [];
            foreach ($relativePath as $coord) {
                if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                    throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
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

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('ExtendedPublicKeyRequest cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('ExtendedPublicKeyRequest cannot be unserialized.');
        }
    }

    final readonly class ExtendedPublicNode implements FieldProjectable
    {
        public string $version;
        public int $depth;
        public string $parentFingerprint;
        public int $childNumber;
        public string $chainCode;
        public string $publicKey;

        public function __construct(
            #[\SensitiveParameter] string $version,
            #[\SensitiveParameter] int $depth,
            #[\SensitiveParameter] string $parentFingerprint,
            #[\SensitiveParameter] int $childNumber,
            #[\SensitiveParameter] string $chainCode,
            #[\SensitiveParameter] string $publicKey,
        ) {
            if (
                strlen($version) !== 4
                || $depth < 0 || $depth > 255
                || strlen($parentFingerprint) !== 4
                || $childNumber < 0 || $childNumber > 4294967295
                || strlen($chainCode) !== 32
                || strlen($publicKey) !== 33
                || ($publicKey[0] !== "\x02" && $publicKey[0] !== "\x03")
            ) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-extended-public-node');
            }
            $this->version = '' . $version;
            $this->depth = $depth;
            $this->parentFingerprint = '' . $parentFingerprint;
            $this->childNumber = $childNumber;
            $this->chainCode = '' . $chainCode;
            $this->publicKey = '' . $publicKey;
        }

        public function projectField(string $field): mixed
        {
            return match ($field) {
                'publicKey' => $this->publicKey,
                default => throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unknown-node-field'),
            };
        }

        /** @return array<string, mixed> */
        public function __serialize(): array
        {
            throw new \BadMethodCallException('ExtendedPublicNode cannot be serialized.');
        }

        /** @param array<string, mixed> $data */
        public function __unserialize(array $data): void
        {
            throw new \BadMethodCallException('ExtendedPublicNode cannot be unserialized.');
        }
    }

    final class SharedPackValidators
    {
        private function __construct() {}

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
            return '' . $raw;
        }

        /** @return array{publicVersion: string} */
        public static function bip32PolicyMeta(string $policy, #[\SensitiveParameter] mixed $raw): array
        {
            if (
                $policy === ''
                || !is_array($raw)
                || !isset($raw['publicVersion'])
                || !is_string($raw['publicVersion'])
                || preg_match('/\A[0-9a-f]{8}\z/', $raw['publicVersion']) !== 1
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-public-version');
            }
            return ['publicVersion' => '' . $raw['publicVersion']];
        }

        public static function bytes32(string $port, #[\SensitiveParameter] mixed $val): string
        {
            return (is_string($val) && $port !== '' && strlen($val) === 32)
                ? $val
                : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }

        public static function bytes20(string $port, #[\SensitiveParameter] mixed $val): string
        {
            return (is_string($val) && $port !== '' && strlen($val) === 20)
                ? $val
                : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }

        public static function bytes21(string $port, #[\SensitiveParameter] mixed $val): string
        {
            return (is_string($val) && $port !== '' && strlen($val) === 21)
                ? $val
                : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }

        public static function bytes22(string $port, #[\SensitiveParameter] mixed $val): string
        {
            return (is_string($val) && $port !== '' && strlen($val) === 22)
                ? $val
                : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }

        public static function nonEmptyString(string $port, #[\SensitiveParameter] mixed $val): string
        {
            return (is_string($val) && $port !== '' && $val !== '')
                ? $val
                : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }

        public static function extendedNode(string $port, #[\SensitiveParameter] mixed $val): ExtendedPublicNode
        {
            return ($val instanceof ExtendedPublicNode && $port !== '')
                ? $val
                : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
    }

    final class Bip32PackOps
    {
        private function __construct() {}

        /**
         * @param array<string, ProtocolNetworkDefinition> $allNetworks
         * @return array<string, mixed>
         */
        public static function entryAdapter(
            ProtocolNetworkDefinition $boundNet,
            string $policy,
            #[\SensitiveParameter] mixed $request,
            array $allNetworks,
        ): array {
            if (
                $allNetworks === []
                || !is_array($request)
                || !array_key_exists('extendedPublicKey', $request)
                || !array_key_exists('relativePath', $request)
            ) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-request-envelope');
            }
            $relativePath = $request['relativePath'];
            if (!is_array($relativePath)) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-relative-path-type');
            }
            if ($relativePath === [] || count($relativePath) > 255 || !array_is_list($relativePath)) {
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

        /**
         * Clean-port atomic BIP32 extended-key admission (stages 5 -> 8).
         * Zero harness shortcut strings; calls Base58Check::decode and Secp256k1PointOperations::admit
         * through Policy P3 INPUT_ADMITTING boundaries via CoreProviderBridge.
         *
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{node: ExtendedPublicNode}
         */
        public static function admitKey(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $req = $in['request'] ?? null;
            $net = $params['network'] ?? null;
            if (!$req instanceof ExtendedPublicKeyRequest || !$net instanceof ProtocolNetworkDefinition) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-admit-args');
            }
            /** @var Base58Check $b58 */
            $b58 = $wiring->get('base58check');
            /** @var Secp256k1PointOperations $ecc */
            $ecc = $wiring->get('secp256k1-point-ops');

            // Stage 5: Base58Check decode -> exact 78-byte BIP32 payload + root metadata.
            $decoded = ProviderBoundary::call(
                ProviderBoundaryKind::INPUT_ADMITTING,
                static fn (): string => $b58->decode($req->extendedPublicKey),
            );
            if ($decoded === '') {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }
            if (strlen($decoded) !== 78) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-bip32-length');
            }

            $versionBin = substr($decoded, 0, 4);
            $depth = ord($decoded[4]);
            $parentFp = substr($decoded, 5, 4);
            $unpacked = unpack('Nnum', substr($decoded, 9, 4));
            if (!is_array($unpacked) || !isset($unpacked['num']) || !is_int($unpacked['num'])) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'unpack-failed');
            }
            $childNum = $unpacked['num'];
            $chainCode = substr($decoded, 13, 32);
            $rawPubKey = substr($decoded, 45, 33);

            if ($depth === 0 && ($parentFp !== "\x00\x00\x00\x00" || $childNum !== 0)) {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-depth0-metadata');
            }

            // Stage 6: 4-byte public version lookup across shipped network map BEFORE point validation.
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

            // Stage 7: Secp256k1 point admission BEFORE network/policy compatibility.
            if ($rawPubKey[0] !== "\x02" && $rawPubKey[0] !== "\x03") {
                throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'invalid-compressed-prefix');
            }
            $admittedKey = ProviderBoundary::call(
                ProviderBoundaryKind::INPUT_ADMITTING,
                static fn (): string => $ecc->admit($rawPubKey),
            );
            if (strlen($admittedKey) !== 33 || $admittedKey !== $rawPubKey) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
            }

            // Stage 8: Network & policy compatibility.
            if ($mappedPolicyOnBoundNet === null || $mappedPolicyOnBoundNet !== $req->policy) {
                throw new CoreException(CoreFailureReason::INCOMPATIBLE_INTENT, 'policy-version-mismatch');
            }

            return [
                'node' => new ExtendedPublicNode(
                    $versionBin,
                    $depth,
                    $parentFp,
                    $childNum,
                    $chainCode,
                    $admittedKey,
                ),
            ];
        }

        /**
         * Iterative CKDpub derivation (stages 9 -> 10) using single-parse Secp256k1PointOperations::addScalar.
         *
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{node: ExtendedPublicNode}
         */
        public static function ckdPath(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $parent = $in['parent'] ?? null;
            $path = $in['path'] ?? null;
            if (
                $params !== []
                || $ctx->policy === ''
                || !$parent instanceof ExtendedPublicNode
                || !is_array($path)
                || $path === []
                || !array_is_list($path)
            ) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-ckd-args');
            }

            // Stage 9: Remaining BIP32 depth guard BEFORE any HMAC call.
            $steps = count($path);
            if ($steps > 255 - $parent->depth) {
                throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'remaining-depth-exceeded');
            }

            /** @var HmacSha512 $hmac */
            $hmac = $wiring->get('hmac-sha512');
            /** @var Sha256 $sha */
            $sha = $wiring->get('sha256');
            /** @var Ripemd160 $ripe */
            $ripe = $wiring->get('ripemd160');
            /** @var Secp256k1PointOperations $ecc */
            $ecc = $wiring->get('secp256k1-point-ops');

            $curPubKey = $parent->publicKey;
            $curChainCode = $parent->chainCode;
            $curDepth = $parent->depth;
            $parentFp = $parent->parentFingerprint;
            $lastChild = $parent->childNumber;

            // Stage 10: Exact-path iterative CKDpub derivation.
            foreach ($path as $idx => $coord) {
                if (!is_int($coord) || $coord < 0 || $coord > 2147483647) {
                    throw new CoreException(CoreFailureReason::BOUNDS_EXCEEDED, 'path-bounds');
                }
                $hmacOut = ProviderBoundary::call(
                    ProviderBoundaryKind::INTERNAL_STAGE,
                    static fn (): string => $hmac->mac($curChainCode, $curPubKey . pack('N', $coord)),
                );
                if (strlen($hmacOut) !== 64) {
                    throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                }
                $il = substr($hmacOut, 0, 32);
                $ir = substr($hmacOut, 32, 32);

                if (strcmp($il, SECP256K1_N_BIN) >= 0) {
                    throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'invalid-child');
                }

                $outcome = ProviderBoundary::call(
                    ProviderBoundaryKind::INTERNAL_STAGE,
                    static fn (): PointAdditionOutcome => $ecc->addScalar($curPubKey, $il),
                );
                if ($outcome->isInfinity()) {
                    throw new CoreException(CoreFailureReason::DERIVATION_REJECTED, 'invalid-child');
                }
                $nextPubKey = $outcome->compressedPublicKey();

                if ($idx === $steps - 1) {
                    $fpSha = ProviderBoundary::call(
                        ProviderBoundaryKind::INTERNAL_STAGE,
                        static fn (): string => $sha->hash($curPubKey),
                    );
                    if (strlen($fpSha) !== 32) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    $fpRipe = ProviderBoundary::call(
                        ProviderBoundaryKind::INTERNAL_STAGE,
                        static fn (): string => $ripe->hash($fpSha),
                    );
                    if (strlen($fpRipe) !== 20) {
                        throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
                    }
                    $parentFp = substr($fpRipe, 0, 4);
                }

                $curPubKey = $nextPubKey;
                $curChainCode = $ir;
                ++$curDepth;
                $lastChild = $coord;
            }

            $derived = new ExtendedPublicNode(
                $parent->version,
                $curDepth,
                $parentFp,
                $lastChild,
                $curChainCode,
                $curPubKey,
            );
            return ['node' => $derived];
        }

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linAdmitKey(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            if ($policy === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-policy');
            }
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

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linCkdPath(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            if ($policy === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-policy');
            }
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

        /** @return array<string, CapabilityDescriptor> */
        public static function sharedCapabilities(): array
        {
            return [
                'extended-public-key-admission' => new CapabilityDescriptor(
                    id: 'extended-public-key-admission',
                    ownership: 'owned',
                    providerContracts: ['base58check', 'secp256k1-point-ops'],
                    inputs: ['request' => ['admitted-public-request' => true]],
                    parameters: ['network' => ['network-context' => true]],
                    outputs: ['node' => 'admitted-public-node'],
                    handler: [self::class, 'admitKey'],
                    outputValidator: [SharedPackValidators::class, 'extendedNode'],
                    lineageTransfer: [self::class, 'linAdmitKey'],
                ),
                'ckd-public-path' => new CapabilityDescriptor(
                    id: 'ckd-public-path',
                    ownership: 'owned',
                    providerContracts: ['hmac-sha512', 'sha256', 'ripemd160', 'secp256k1-point-ops'],
                    inputs: ['parent' => ['admitted-public-node' => true], 'path' => ['admitted-relative-path' => true]],
                    parameters: [],
                    outputs: ['node' => 'derived-public-node'],
                    handler: [self::class, 'ckdPath'],
                    outputValidator: [SharedPackValidators::class, 'extendedNode'],
                    lineageTransfer: [self::class, 'linCkdPath'],
                ),
                'sha256' => new CapabilityDescriptor(
                    id: 'sha256',
                    ownership: 'delegated',
                    providerContracts: ['sha256'],
                    inputs: ['bytes' => [
                        'bytes' => true,
                        'derived-compressed-public-key' => true,
                        'witness-v0-keyhash-script' => true,
                        'sha256-digest' => true,
                        'hash160-digest' => true,
                    ]],
                    parameters: [],
                    outputs: ['digest' => 'sha256-digest'],
                    handler: [HashPackOps::class, 'sha256'],
                    outputValidator: [SharedPackValidators::class, 'bytes32'],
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
                    outputValidator: [SharedPackValidators::class, 'bytes20'],
                    lineageTransfer: [HashPackOps::class, 'linRipemd160'],
                ),
            ];
        }

        /** @return array<string, array<string, string>> */
        public static function sharedProjections(): array
        {
            return [
                'admitted-public-request' => ['relativePath' => 'admitted-relative-path'],
                'derived-public-node' => ['publicKey' => 'derived-compressed-public-key'],
            ];
        }
    }

    final class HashPackOps
    {
        private function __construct() {}

        /**
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{digest: string}
         */
        public static function sha256(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $bytes = $in['bytes'] ?? null;
            if (!is_string($bytes) || $params !== [] || $ctx->policy === '') {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            /** @var Sha256 $sha */
            $sha = $wiring->get('sha256');
            return [
                'digest' => ProviderBoundary::call(
                    ProviderBoundaryKind::INTERNAL_STAGE,
                    static fn (): string => $sha->hash($bytes),
                ),
            ];
        }

        /**
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{digest: string}
         */
        public static function ripemd160(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $bytes = $in['bytes'] ?? null;
            if (!is_string($bytes) || $params !== [] || $ctx->policy === '') {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            /** @var Ripemd160 $ripe */
            $ripe = $wiring->get('ripemd160');
            return [
                'digest' => ProviderBoundary::call(
                    ProviderBoundaryKind::INTERNAL_STAGE,
                    static fn (): string => $ripe->hash($bytes),
                ),
            ];
        }

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linSha256(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            if ($policy === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-policy');
            }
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

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linRipemd160(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            $inFact = $inFacts['bytes'];
            if ($policy === '' || $inFact->type !== 'sha256-digest') {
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
}

// =============================================================================
// 6. Internal Bitcoin Pack & Inspection Layer (Composition over Inheritance,
//    Zero class_alias, Zero out-of-scope chains):
//    PayCryptoMe\Primitives\FreezeLab\Internal\Bitcoin
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Internal\Bitcoin {
    use PayCryptoMe\FitnessLab\CandidateA\AssemblyInspectionView as CoreAssemblyInspectionView;
    use PayCryptoMe\FitnessLab\CandidateA\CapabilityDescriptor;
    use PayCryptoMe\FitnessLab\CandidateA\ContractSpec;
    use PayCryptoMe\FitnessLab\CandidateA\CoreException;
    use PayCryptoMe\FitnessLab\CandidateA\CoreFailureReason;
    use PayCryptoMe\FitnessLab\CandidateA\GenericProviderWiring;
    use PayCryptoMe\FitnessLab\CandidateA\LineageFact;
    use PayCryptoMe\FitnessLab\CandidateA\NetworkSchema;
    use PayCryptoMe\FitnessLab\CandidateA\ProtocolNetworkDefinition;
    use PayCryptoMe\FitnessLab\CandidateA\ProtocolPack;
    use PayCryptoMe\FitnessLab\CandidateA\ProviderBoundary;
    use PayCryptoMe\FitnessLab\CandidateA\ProviderBoundaryKind;
    use PayCryptoMe\FitnessLab\CandidateA\RouteInspectionView as CoreRouteInspectionView;
    use PayCryptoMe\FitnessLab\CandidateA\RouteRuntimeContext;
    use PayCryptoMe\FitnessLab\CandidateA\RouteSpec;
    use PayCryptoMe\FitnessLab\CandidateA\SecurityTier;
    use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\AddressPolicy;
    use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\PublicAddressResult;
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use PayCryptoMe\Primitives\FreezeLab\Inspection\AssemblyInspectionView;
    use PayCryptoMe\Primitives\FreezeLab\Inspection\RouteInspectionView;
    use PayCryptoMe\Primitives\FreezeLab\Inspection\StepInspectionView;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Shared\Bip32PackOps;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Shared\CoreProviderBridge;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Shared\ExtendedPublicKeyRequest;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Shared\SharedPackValidators;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Base58Check;
    use PayCryptoMe\Primitives\FreezeLab\Provider\SegwitV0KeyHashEncoder;
    use function PayCryptoMe\FitnessLab\CandidateA\mergeNetworkOrigins;
    use function PayCryptoMe\FitnessLab\CandidateA\mergeSourceOrigins;

    final class BitcoinPackOps
    {
        private function __construct() {}

        public static function validateResultPort(string $port, #[\SensitiveParameter] mixed $val): PublicAddressResult
        {
            return ($val instanceof PublicAddressResult && $port !== '')
                ? $val
                : throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }

        /**
         * @param array<string, mixed> $exports
         * @param array<string, mixed> $meta
         */
        public static function resultAdapter(
            #[\SensitiveParameter] array $exports,
            ProtocolNetworkDefinition $net,
            string $policy,
            #[\SensitiveParameter] array $meta,
        ): PublicAddressResult {
            $res = $exports['result'] ?? null;
            if (
                !$res instanceof PublicAddressResult
                || $res->networkId !== $net->identifier
                || $res->policy !== $policy
                || !isset($meta['expectedPath'])
                || $res->relativePath !== $meta['expectedPath']
            ) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-result-object');
            }
            return $res;
        }

        /**
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{payload: string}
         */
        public static function p2pkhPayload(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $kh = $in['keyHash'] ?? null;
            $ver = $params['version'] ?? null;
            if ($ctx->policy === '' || !is_string($kh) || strlen($kh) !== 20 || !is_string($ver) || strlen($ver) !== 1) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            return ['payload' => $ver . $kh];
        }

        /**
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{script: string}
         */
        public static function witnessV0Script(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $kh = $in['keyHash'] ?? null;
            if ($params !== [] || $ctx->policy === '' || !is_string($kh) || strlen($kh) !== 20) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            return ['script' => "\x00\x14" . $kh];
        }

        /**
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{payload: string}
         */
        public static function p2shPayload(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $sh = $in['scriptHash'] ?? null;
            $ver = $params['version'] ?? null;
            if ($ctx->policy === '' || !is_string($sh) || strlen($sh) !== 20 || !is_string($ver) || strlen($ver) !== 1) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            return ['payload' => $ver . $sh];
        }

        /**
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{address: string}
         */
        public static function base58Encode(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $payload = $in['payload'] ?? null;
            if (!is_string($payload) || $payload === '' || $params !== [] || $ctx->policy === '') {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            /** @var Base58Check $b58 */
            $b58 = $wiring->get('base58check');
            $address = ProviderBoundary::call(
                ProviderBoundaryKind::INTERNAL_STAGE,
                static fn (): string => $b58->encode($payload),
            );
            if (!is_string($address) || preg_match('/\A[1-9A-HJ-NP-Za-km-z]{25,35}\z/', $address) !== 1) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'malformed-base58-address');
            }
            return ['address' => $address];
        }

        /**
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{address: string}
         */
        public static function segwitV0Encode(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $hrp = $params['hrp'] ?? null;
            $program = $in['program'] ?? null;
            if (!is_string($hrp) || $hrp === '' || !is_string($program) || strlen($program) !== 20 || $ctx->policy === '') {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            /** @var SegwitV0KeyHashEncoder $segwit */
            $segwit = $wiring->get('segwit-v0-keyhash-encoder');
            $address = ProviderBoundary::call(
                ProviderBoundaryKind::INTERNAL_STAGE,
                static fn (): string => $segwit->encode($hrp, $program),
            );
            if (
                !is_string($address)
                || strlen($address) !== strlen($hrp) + 40
                || !str_starts_with($address, $hrp . '1q')
                || preg_match('/\A[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}\z/', substr($address, strlen($hrp) + 2)) !== 1
            ) {
                throw new CoreException(CoreFailureReason::PROVIDER_FAILURE, 'malformed-bech32-address');
            }
            return ['address' => $address];
        }

        /**
         * Reads ONLY ExtendedPublicKeyRequest and encoded address to construct
         * Bitcoin\Address\PublicAddressResult (matching Candidate A's 5-step flow, zero side-channel).
         *
         * @param array<string, mixed> $in
         * @param array<string, mixed> $params
         * @return array{result: PublicAddressResult}
         */
        public static function publicAddressResult(
            #[\SensitiveParameter] array $in,
            #[\SensitiveParameter] array $params,
            #[\SensitiveParameter] GenericProviderWiring $wiring,
            #[\SensitiveParameter] RouteRuntimeContext $ctx,
        ): array {
            $req = $in['request'] ?? null;
            $addr = $in['address'] ?? null;
            if ($params !== [] || !$req instanceof ExtendedPublicKeyRequest || !is_string($addr) || $addr === '') {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE);
            }
            if ($req->networkId !== $ctx->network->identifier || $req->policy !== $ctx->policy) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'context-mismatch');
            }
            try {
                $result = new PublicAddressResult(
                    address: $addr,
                    networkId: $req->networkId,
                    policy: $req->policy,
                    relativePath: $req->relativePath,
                );
            } catch (PrimitivesException) {
                throw new CoreException(CoreFailureReason::INTERNAL_FAILURE, 'invalid-public-address-result');
            }
            return ['result' => $result];
        }

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linP2pkhPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            if ($policy === '' || $inFacts['keyHash']->subjectType !== 'derived-compressed-public-key') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-key-hash-lineage');
            }
            return [
                'payload' => new LineageFact(
                    type: 'p2pkh-payload',
                    originId: 'out:' . $nodeKey . ':payload',
                    sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                    networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                    sensitivity: SecurityTier::PUBLIC_ONLY,
                    terminalPolicy: AddressPolicy::P2PKH,
                    tags: $inFacts['keyHash']->tags,
                ),
            ];
        }

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linWitnessV0Script(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            if ($policy === '' || $inFacts['keyHash']->subjectType !== 'derived-compressed-public-key') {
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

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linP2shPayload(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            if ($policy === '' || $inFacts['scriptHash']->subjectType !== 'witness-v0-keyhash-script') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-script-hash-lineage');
            }
            return [
                'payload' => new LineageFact(
                    type: 'p2sh-payload',
                    originId: 'out:' . $nodeKey . ':payload',
                    sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                    networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                    sensitivity: SecurityTier::PUBLIC_ONLY,
                    terminalPolicy: AddressPolicy::P2SH_P2WPKH,
                    tags: $inFacts['scriptHash']->tags,
                ),
            ];
        }

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linBase58Encode(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            if ($policy === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'empty-policy');
            }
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

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linSegwitV0Encode(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            if ($policy === '' || $inFacts['program']->subjectType !== 'derived-compressed-public-key') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-witness-program-lineage');
            }
            return [
                'address' => new LineageFact(
                    type: 'address-text',
                    originId: 'out:' . $nodeKey . ':address',
                    sourceOrigins: mergeSourceOrigins($inFacts, $paramFacts),
                    networkOrigins: mergeNetworkOrigins($inFacts, $paramFacts),
                    sensitivity: SecurityTier::PUBLIC_ONLY,
                    terminalPolicy: AddressPolicy::P2WPKH,
                    tags: $inFacts['program']->tags,
                ),
            ];
        }

        /**
         * @param array<string, LineageFact> $inFacts
         * @param array<string, LineageFact> $paramFacts
         * @return array<string, LineageFact>
         */
        public static function linPublicAddressResult(string $nodeKey, array $inFacts, array $paramFacts, string $policy): array
        {
            $addrFact = $inFacts['address'];
            $reqFact = $inFacts['request'];
            if ($policy === '' || ($addrFact->tags['requestOrigin'] ?? null) !== $reqFact->originId) {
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

        /**
         * @param array<string, LineageFact> $exports
         * @param array<string, string> $rootIn
         * @param array<string, string> $rootParams
         */
        public static function verifyHash160Export(
            #[\SensitiveParameter] array $exports,
            array $rootIn,
            array $rootParams,
            string $policy,
        ): void {
            if ($rootParams !== [] || $policy === '' || ($exports['digest']->tags['subjectOrigin'] ?? null) !== $rootIn['bytes']) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-hash160-lineage');
            }
        }

        /**
         * @param array<string, LineageFact> $exports
         * @param array<string, string> $rootIn
         * @param array<string, string> $rootParams
         */
        public static function verifyKeyHashAddressExport(
            #[\SensitiveParameter] array $exports,
            array $rootIn,
            array $rootParams,
            string $policy,
        ): void {
            $fact = $exports['address'];
            if (!isset($rootIn['keyHash']) || $fact->networkOrigins !== [$rootParams['network']]) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
            }
            if ($fact->terminalPolicy !== $policy) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'policy-terminal-mismatch');
            }
        }

        /**
         * @param array<string, LineageFact> $exports
         * @param array<string, string> $rootIn
         * @param array<string, string> $rootParams
         */
        public static function verifyPublicAddressExport(
            #[\SensitiveParameter] array $exports,
            array $rootIn,
            array $rootParams,
            string $policy,
        ): void {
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

    final class BitcoinPackBuilder
    {
        public const string M06_DIGEST = 'b1f62f4f794aca0c82b85006ab90c58b2455e53dde3bfbf60348fcd07d2b9fa4';
        public const string M07_DIGEST = 'f36cb33f615815ff61de1b37a58c92bce35e8cd7a24c3805e9543a0490837262';

        private function __construct() {}

        /**
         * Literal M06 P2PKH Pack Recipe (G12):
         * - 3 flows: hash160, public-address, p2pkh-address
         * - 2 routes: mainnet/p2pkh, testnet/p2pkh
         * - 5 contracts: sha256, ripemd160, hmac-sha512, secp256k1-point-ops, base58check
         * - Pinned digest: b1f62f4f794aca0c82b85006ab90c58b2455e53dde3bfbf60348fcd07d2b9fa4
         */
        public static function buildBitcoinM06P2pkhPack(): ProtocolPack
        {
            $schema = self::networkSchema();
            $networks = self::shippedProtocolNetworks($schema);
            $entry = [Bip32PackOps::class, 'entryAdapter'];
            $result = [BitcoinPackOps::class, 'resultAdapter'];

            $routes = [
                new RouteSpec(
                    networkId: 'mainnet',
                    policy: AddressPolicy::P2PKH,
                    rootFlow: 'public-address',
                    expectedBodyContract: 'public-address',
                    targets: [['at' => ['encode'], 'composition' => 'p2pkh-address']],
                    entryAdapter: $entry,
                    resultAdapter: $result,
                ),
                new RouteSpec(
                    networkId: 'testnet',
                    policy: AddressPolicy::P2PKH,
                    rootFlow: 'public-address',
                    expectedBodyContract: 'public-address',
                    targets: [['at' => ['encode'], 'composition' => 'p2pkh-address']],
                    entryAdapter: $entry,
                    resultAdapter: $result,
                ),
            ];

            return new ProtocolPack(
                protocolId: 'bitcoin',
                revisionId: 'bitcoin-m06-p2pkh-v1',
                maxSecurityTier: SecurityTier::PUBLIC_ONLY,
                networkSchema: $schema,
                networks: $networks,
                capabilities: self::m06Capabilities(),
                contracts: self::contracts(),
                projections: Bip32PackOps::sharedProjections(),
                flows: self::m06Flows(),
                routeSpecs: $routes,
                requiredProviderContracts: CoreProviderBridge::M06_CONTRACTS,
                preludeLabel: 'raw-public-request-admission',
            );
        }

        /**
         * Complete M07 Pack Recipe:
         * - 5 flows, 6 routes, 6 contracts
         * - Pinned digest: f36cb33f615815ff61de1b37a58c92bce35e8cd7a24c3805e9543a0490837262
         */
        public static function buildBitcoinM07Pack(): ProtocolPack
        {
            $schema = self::networkSchema();
            $networks = self::shippedProtocolNetworks($schema);
            $entry = [Bip32PackOps::class, 'entryAdapter'];
            $result = [BitcoinPackOps::class, 'resultAdapter'];

            $routes = [];
            foreach (['mainnet', 'testnet'] as $netId) {
                foreach ([
                    AddressPolicy::P2PKH => 'p2pkh-address',
                    AddressPolicy::P2SH_P2WPKH => 'nested-witness-address',
                    AddressPolicy::P2WPKH => 'native-witness-address',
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
                networks: $networks,
                capabilities: self::m07Capabilities(),
                contracts: self::contracts(),
                projections: Bip32PackOps::sharedProjections(),
                flows: self::m07Flows(),
                routeSpecs: $routes,
                requiredProviderContracts: CoreProviderBridge::M07_CONTRACTS,
                preludeLabel: 'raw-public-request-admission',
            );
        }

        private static function networkSchema(): NetworkSchema
        {
            return new NetworkSchema(
                requiredParameters: [
                    'p2pkhVersion' => [SharedPackValidators::class, 'hexByte'],
                    'p2shVersion' => [SharedPackValidators::class, 'hexByte'],
                    'segwitHrp' => [SharedPackValidators::class, 'hrpString'],
                ],
                allowedPolicies: [
                    AddressPolicy::P2PKH => true,
                    AddressPolicy::P2SH_P2WPKH => true,
                    AddressPolicy::P2WPKH => true,
                ],
                projectedParameterTypes: [
                    'p2pkhVersion' => 'p2pkh-version',
                    'p2shVersion' => 'p2sh-version',
                    'segwitHrp' => 'segwit-hrp',
                ],
                policyMetadataValidator: [SharedPackValidators::class, 'bip32PolicyMeta'],
            );
        }

        /** @return list<ProtocolNetworkDefinition> */
        private static function shippedProtocolNetworks(NetworkSchema $schema): array
        {
            return [
                ProtocolNetworkDefinition::fromSchema(
                    $schema,
                    'mainnet',
                    ['p2pkhVersion' => '00', 'p2shVersion' => '05', 'segwitHrp' => 'bc'],
                    [
                        AddressPolicy::P2PKH => ['publicVersion' => '0488b21e'],
                        AddressPolicy::P2SH_P2WPKH => ['publicVersion' => '049d7cb2'],
                        AddressPolicy::P2WPKH => ['publicVersion' => '04b24746'],
                    ],
                ),
                ProtocolNetworkDefinition::fromSchema(
                    $schema,
                    'testnet',
                    ['p2pkhVersion' => '6f', 'p2shVersion' => 'c4', 'segwitHrp' => 'tb'],
                    [
                        AddressPolicy::P2PKH => ['publicVersion' => '043587cf'],
                        AddressPolicy::P2SH_P2WPKH => ['publicVersion' => '044a5262'],
                        AddressPolicy::P2WPKH => ['publicVersion' => '045f1cf6'],
                    ],
                ),
            ];
        }

        /** @return array<string, CapabilityDescriptor> */
        private static function m06Capabilities(): array
        {
            return Bip32PackOps::sharedCapabilities() + [
                'p2pkh-payload' => new CapabilityDescriptor(
                    id: 'p2pkh-payload',
                    ownership: 'owned',
                    providerContracts: [],
                    inputs: ['keyHash' => ['hash160-digest' => true]],
                    parameters: ['version' => ['p2pkh-version' => true]],
                    outputs: ['payload' => 'p2pkh-payload'],
                    handler: [BitcoinPackOps::class, 'p2pkhPayload'],
                    outputValidator: [SharedPackValidators::class, 'bytes21'],
                    lineageTransfer: [BitcoinPackOps::class, 'linP2pkhPayload'],
                ),
                'base58check-encode' => new CapabilityDescriptor(
                    id: 'base58check-encode',
                    ownership: 'delegated',
                    providerContracts: ['base58check'],
                    inputs: ['payload' => ['p2pkh-payload' => true, 'p2sh-payload' => true]],
                    parameters: [],
                    outputs: ['address' => 'address-text'],
                    handler: [BitcoinPackOps::class, 'base58Encode'],
                    outputValidator: [SharedPackValidators::class, 'nonEmptyString'],
                    lineageTransfer: [BitcoinPackOps::class, 'linBase58Encode'],
                ),
                'public-address-result' => new CapabilityDescriptor(
                    id: 'public-address-result',
                    ownership: 'owned',
                    providerContracts: [],
                    inputs: ['request' => ['admitted-public-request' => true], 'address' => ['address-text' => true]],
                    parameters: [],
                    outputs: ['result' => 'public-address-result'],
                    handler: [BitcoinPackOps::class, 'publicAddressResult'],
                    outputValidator: [BitcoinPackOps::class, 'validateResultPort'],
                    lineageTransfer: [BitcoinPackOps::class, 'linPublicAddressResult'],
                ),
            ];
        }

        /** @return array<string, CapabilityDescriptor> */
        private static function m07Capabilities(): array
        {
            return self::m06Capabilities() + [
                'witness-v0-keyhash-script' => new CapabilityDescriptor(
                    id: 'witness-v0-keyhash-script',
                    ownership: 'owned',
                    providerContracts: [],
                    inputs: ['keyHash' => ['hash160-digest' => true]],
                    parameters: [],
                    outputs: ['script' => 'witness-v0-keyhash-script'],
                    handler: [BitcoinPackOps::class, 'witnessV0Script'],
                    outputValidator: [SharedPackValidators::class, 'bytes22'],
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
                    outputValidator: [SharedPackValidators::class, 'bytes21'],
                    lineageTransfer: [BitcoinPackOps::class, 'linP2shPayload'],
                ),
                'segwit-v0-keyhash-encode' => new CapabilityDescriptor(
                    id: 'segwit-v0-keyhash-encode',
                    ownership: 'delegated',
                    providerContracts: ['segwit-v0-keyhash-encoder'],
                    inputs: ['program' => ['hash160-digest' => true]],
                    parameters: ['hrp' => ['segwit-hrp' => true]],
                    outputs: ['address' => 'address-text'],
                    handler: [BitcoinPackOps::class, 'segwitV0Encode'],
                    outputValidator: [SharedPackValidators::class, 'nonEmptyString'],
                    lineageTransfer: [BitcoinPackOps::class, 'linSegwitV0Encode'],
                ),
            ];
        }

        /** @return list<ContractSpec> */
        private static function contracts(): array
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

        /** @return list<array<string, mixed>> */
        private static function m06Flows(): array
        {
            return [
                [
                    'id' => 'hash160',
                    'contract' => 'hash160',
                    'steps' => [
                        ['id' => 'sha', 'capability' => 'sha256', 'inputs' => ['bytes' => ['input' => 'bytes']], 'parameters' => []],
                        ['id' => 'ripe', 'capability' => 'ripemd160', 'inputs' => ['bytes' => ['step' => 'sha', 'output' => 'digest']], 'parameters' => []],
                    ],
                    'outputs' => ['digest' => ['step' => 'ripe', 'output' => 'digest']],
                ],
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
            ];
        }

        /** @return list<array<string, mixed>> */
        private static function m07Flows(): array
        {
            $flows = self::m06Flows();
            $flows[] = [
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
            ];
            $flows[] = [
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
            ];
            return $flows;
        }
    }

    final class BitcoinInspectionMapper
    {
        private function __construct() {}

        public static function mapAssembly(CoreAssemblyInspectionView $core): AssemblyInspectionView
        {
            if ($core->preludeLabel === null) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $routes = [];
            foreach ($core->routes as $rk => $coreRoute) {
                $routes[$rk] = self::mapRoute($coreRoute);
            }
            return new AssemblyInspectionView(
                protocolId: $core->protocolId,
                revisionId: $core->revisionId,
                maxSecurityTier: $core->maxSecurityTier,
                catalogueDigest: $core->catalogueDigest,
                preludeCapability: $core->preludeLabel,
                supportedRoutes: $core->supportedRoutes,
                providerBindings: $core->providerBindings,
                routes: $routes,
            );
        }

        public static function mapRoute(CoreRouteInspectionView $core): RouteInspectionView
        {
            $steps = [];
            foreach ($core->steps as $idx => $coreStep) {
                /** @var array<string, array<string, mixed>> $inputs */
                $inputs = $coreStep->inputs;
                /** @var array<string, array<string, mixed>> $parameters */
                $parameters = $coreStep->parameters;
                $steps[] = new StepInspectionView(
                    index: $idx,
                    occurrencePath: $coreStep->at,
                    capability: $coreStep->capability,
                    ownership: $coreStep->ownership,
                    securityTier: $coreStep->securityTier,
                    providerContracts: $coreStep->providerContracts,
                    providerLabels: $coreStep->providerLabels,
                    inputs: $inputs,
                    parameters: $parameters,
                    outputs: $coreStep->outputs,
                );
            }
            /** @var array<string, array<string, mixed>> $outputs */
            $outputs = $core->outputs;
            return new RouteInspectionView(
                routeKey: $core->routeKey,
                networkId: $core->networkId,
                policy: $core->policy,
                bodyContract: $core->bodyContract,
                rootFlow: $core->rootFlow,
                stepCount: $core->stepCount,
                steps: $steps,
                outputs: $outputs,
            );
        }
    }
}

// =============================================================================
// 7. Real Runtime & Vendor Adapters:
//    PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\{Runtime, Simplito, Tuupola}
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Runtime {
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use PayCryptoMe\Primitives\FreezeLab\Provider\HmacSha512;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Ripemd160;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Sha256;

    final class PhpRuntimeEnvironmentCheck
    {
        private function __construct() {}

        public static function verifyDefaultM06(): void
        {
            if (
                PHP_INT_SIZE < 8
                || !extension_loaded('hash')
                || !extension_loaded('ctype')
                || !extension_loaded('gmp')
                || !in_array('sha256', hash_algos(), true)
                || !in_array('ripemd160', hash_algos(), true)
                || !in_array('sha512', hash_hmac_algos(), true)
                || !class_exists(\Elliptic\EC::class)
                || !class_exists(\BN\BN::class)
                || !class_exists(\Tuupola\Base58::class)
                || !class_exists(\Tuupola\Base58\PhpEncoder::class)
            ) {
                throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
            }
        }
    }

    final readonly class PhpRuntimeSha256 implements Sha256
    {
        public function hash(#[\SensitiveParameter] mixed $bytes): string
        {
            if (!is_string($bytes)) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if (!extension_loaded('hash') || !in_array('sha256', hash_algos(), true)) {
                throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
            }
            try {
                $digest = hash('sha256', $bytes, true);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            if (!is_string($digest) || strlen($digest) !== 32) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            return $digest;
        }
    }

    final readonly class PhpRuntimeRipemd160 implements Ripemd160
    {
        public function hash(#[\SensitiveParameter] mixed $bytes): string
        {
            if (!is_string($bytes)) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if (!extension_loaded('hash') || !in_array('ripemd160', hash_algos(), true)) {
                throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
            }
            try {
                $digest = hash('ripemd160', $bytes, true);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            if (!is_string($digest) || strlen($digest) !== 20) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            return $digest;
        }
    }

    final readonly class PhpRuntimeHmacSha512 implements HmacSha512
    {
        public function mac(#[\SensitiveParameter] mixed $key, #[\SensitiveParameter] mixed $data): string
        {
            if (!is_string($key) || !is_string($data)) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if (!extension_loaded('hash') || !in_array('sha512', hash_hmac_algos(), true)) {
                throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
            }
            try {
                $mac = hash_hmac('sha512', $data, $key, true);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            if (!is_string($mac) || strlen($mac) !== 64) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            return $mac;
        }
    }
}

namespace PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Simplito {
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use PayCryptoMe\Primitives\FreezeLab\Provider\PointAdditionOutcome;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Secp256k1PointOperations;

    /**
     * Exact Issue #50 Simplito elliptic-php 1.0.13 adapter obligations:
     * - Pre-parse 33B / 0x02|0x03 / 0 < x < FIELD_PRIME / ctype_xdigit (blocks raw mod-p x_over_field acceptance)
     * - Exact Exception('Invalid point') -> MALFORMED_INPUT
     * - Post-parse validate()['result'] !== true, non-canonical round-trip, or other Throwable -> PROVIDER_FAILURE
     * - Single-parse addScalar checking 0 <= tweak < n without mod-n reduction (tweak === 0 valid after parent check)
     */
    final class SimplitoSecp256k1Adapter implements Secp256k1PointOperations
    {
        private const string FIELD_PRIME_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xfc\x2f";
        private const string GROUP_ORDER_BIN = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x41";
        private const string ZERO_32 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

        private ?\Elliptic\EC $ec = null;

        public function __construct(
            private readonly ?\Closure $validateOverride = null,
            private readonly ?\Closure $roundTripOverride = null,
        ) {}

        public function admit(#[\SensitiveParameter] mixed $compressedPublicKey): string
        {
            return $this->parseAndValidate($compressedPublicKey)['canonical'];
        }

        public function addScalar(
            #[\SensitiveParameter] mixed $compressedPublicKey,
            #[\SensitiveParameter] mixed $tweak,
        ): PointAdditionOutcome {
            if (!is_string($tweak) || strlen($tweak) !== 32 || strcmp($tweak, self::GROUP_ORDER_BIN) >= 0) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }

            $admitted = $this->parseAndValidate($compressedPublicKey);
            if ($tweak === self::ZERO_32) {
                return PointAdditionOutcome::finite($admitted['canonical']);
            }

            $tweakHex = bin2hex($tweak);
            if (!ctype_xdigit($tweakHex)) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            try {
                $ec = $this->ec();
                $sum = $admitted['point']->add($ec->g->mul(new \BN\BN($tweakHex, 16)));
                if (!is_object($sum) || !method_exists($sum, 'isInfinity') || !method_exists($sum, 'encode')) {
                    throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
                }
                if ($sum->isInfinity() === true) {
                    return PointAdditionOutcome::infinity();
                }
                $serialized = $sum->encode('hex', true);
            } catch (PrimitivesException $e) {
                throw $e;
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            if (!is_string($serialized) || strlen($serialized) !== 66 || !ctype_xdigit($serialized)) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }
            $outBytes = hex2bin(strtolower($serialized));
            if (!is_string($outBytes) || strlen($outBytes) !== 33) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            return PointAdditionOutcome::finite($outBytes);
        }

        /**
         * @return array{canonical: string, point: object}
         */
        private function parseAndValidate(#[\SensitiveParameter] mixed $point): array
        {
            if (!is_string($point) || strlen($point) !== 33) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            $prefix = $point[0];
            if ($prefix !== "\x02" && $prefix !== "\x03") {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            $xBytes = substr($point, 1);
            if (strcmp($xBytes, self::ZERO_32) <= 0 || strcmp($xBytes, self::FIELD_PRIME_BIN) >= 0) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }

            $hex = bin2hex($point);
            if (!ctype_xdigit($hex)) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }

            try {
                $key = $this->ec()->keyFromPublic($hex, 'hex');
            } catch (\Exception $error) {
                if ($error::class === \Exception::class && $error->getMessage() === 'Invalid point') {
                    throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
                }
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            try {
                $validation = $this->validateOverride !== null
                    ? ($this->validateOverride)($key)
                    : $key->validate();
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            if (
                !is_array($validation)
                || !array_key_exists('result', $validation)
                || !is_bool($validation['result'])
                || $validation['result'] !== true
            ) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            try {
                $serialized = $this->roundTripOverride !== null
                    ? ($this->roundTripOverride)($key)
                    : $key->getPublic(true, 'hex');
                $parsedPoint = $key->getPublic();
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            if (
                !is_object($parsedPoint)
                || !is_string($serialized)
                || strlen($serialized) !== 66
                || !ctype_xdigit($serialized)
            ) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            $canonical = hex2bin(strtolower($serialized));
            if (!is_string($canonical) || $canonical !== $point) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            return ['canonical' => '' . $canonical, 'point' => $parsedPoint];
        }

        private function ec(): \Elliptic\EC
        {
            if ($this->ec === null) {
                if (!extension_loaded('gmp') || !class_exists(\Elliptic\EC::class) || !class_exists(\BN\BN::class)) {
                    throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
                }
                try {
                    $this->ec = new \Elliptic\EC('secp256k1');
                } catch (\Throwable) {
                    throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
                }
            }
            return $this->ec;
        }
    }
}

namespace PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Tuupola {
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Base58Check;

    /**
     * Exact Issue #50 + M04 Tuupola Base58 2.2.0 PhpEncoder adapter obligations:
     * - Uses Tuupola\Base58 (PhpEncoder, never GmpEncoder due to all-'1' checksum bypass)
     * - Enforces 1..160B decode / 1..78B encode bounds and >= 5B raw checked envelope
     * - Applies exact M04 differential re-encode rule (codec-composition-probe.php:63-74) on
     *   checked-decode RuntimeException to distinguish bad checksum (MALFORMED_INPUT) from
     *   provider fault on self-consistent text (PROVIDER_FAILURE)
     * - Policy P3 fresh rethrow prevents raw non-UTF-8 vendor InvalidArgumentException echo
     */
    final readonly class TuupolaBase58CheckAdapter implements Base58Check
    {
        public function __construct(
            private ?\Closure $checkedDecodeOverride = null,
            private ?\Closure $encodeOverride = null,
        ) {}

        public function decode(#[\SensitiveParameter] mixed $text): string
        {
            if (!is_string($text) || $text === '' || strlen($text) > 160) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if (!class_exists(\Tuupola\Base58::class) || !class_exists(\Tuupola\Base58\PhpEncoder::class)) {
                throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
            }

            try {
                $rawBase58 = new \Tuupola\Base58([
                    'characters' => \Tuupola\Base58::BITCOIN,
                    'encoder' => new \Tuupola\Base58\PhpEncoder(['characters' => \Tuupola\Base58::BITCOIN]),
                ]);
                $raw = $rawBase58->decode($text);
            } catch (\InvalidArgumentException) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            if (!is_string($raw) || strlen($raw) < 5) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }

            $first = ord($raw[0]);
            $checked = new \Tuupola\Base58\PhpEncoder([
                'characters' => \Tuupola\Base58::BITCOIN,
                'check' => true,
                'version' => $first,
            ]);
            $payload = substr($raw, 0, -4);

            try {
                $body = $this->checkedDecodeOverride !== null
                    ? ($this->checkedDecodeOverride)($text)
                    : $checked->decode($text);
            } catch (\RuntimeException) {
                try {
                    $reencoded = $checked->encode(substr($payload, 1));
                } catch (\Throwable) {
                    throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
                }
                throw new PrimitivesException(
                    $reencoded === $text ? FailureReason::PROVIDER_FAILURE : FailureReason::MALFORMED_INPUT,
                );
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            if (!is_string($body) || chr($first) . $body !== $payload) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            return '' . $payload;
        }

        public function encode(#[\SensitiveParameter] mixed $payload): string
        {
            if (!is_string($payload) || $payload === '' || strlen($payload) > 78) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if (!class_exists(\Tuupola\Base58::class) || !class_exists(\Tuupola\Base58\PhpEncoder::class)) {
                throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
            }

            try {
                $checked = new \Tuupola\Base58\PhpEncoder([
                    'characters' => \Tuupola\Base58::BITCOIN,
                    'check' => true,
                    'version' => ord($payload[0]),
                ]);
                $text = $this->encodeOverride !== null
                    ? ($this->encodeOverride)($payload)
                    : $checked->encode(substr($payload, 1));
            } catch (\Throwable) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            if (!is_string($text) || preg_match('/\A[1-9A-HJ-NP-Za-km-z]{1,160}\z/', $text) !== 1) {
                throw new PrimitivesException(FailureReason::PROVIDER_FAILURE);
            }

            return '' . $text;
        }
    }
}

// =============================================================================
// 8. Verification Doubles & Exhaustive Freeze Probe Runner:
//    PayCryptoMe\Primitives\FreezeLab\Probe
// =============================================================================

namespace PayCryptoMe\Primitives\FreezeLab\Probe {
    use PayCryptoMe\FitnessLab\CandidateA\CoreException;
    use PayCryptoMe\FitnessLab\CandidateA\CoreFailureReason;
    use PayCryptoMe\FitnessLab\CandidateA\ProtocolPack;
    use PayCryptoMe\FitnessLab\CandidateA\RouteSpec;
    use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\AddressPolicy;
    use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\DerivePublicAddress;
    use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\NetworkDefinition;
    use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\NetworkDefinitions;
    use PayCryptoMe\Primitives\FreezeLab\Bitcoin\Address\PublicAddressResult;
    use PayCryptoMe\Primitives\FreezeLab\Failure\FailureReason;
    use PayCryptoMe\Primitives\FreezeLab\Failure\PrimitivesException;
    use PayCryptoMe\Primitives\FreezeLab\Failure\SetupDiagnostic;
    use PayCryptoMe\Primitives\FreezeLab\Inspection\AssemblyInspectionView;
    use PayCryptoMe\Primitives\FreezeLab\Inspection\RouteInspectionView;
    use PayCryptoMe\Primitives\FreezeLab\Inspection\StepInspectionView;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Runtime\PhpRuntimeHmacSha512;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Runtime\PhpRuntimeRipemd160;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Runtime\PhpRuntimeSha256;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Simplito\SimplitoSecp256k1Adapter;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Adapter\Tuupola\TuupolaBase58CheckAdapter;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Bitcoin\BitcoinPackBuilder;
    use PayCryptoMe\Primitives\FreezeLab\Internal\Shared\ExtendedPublicKeyRequest;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Base58Check;
    use PayCryptoMe\Primitives\FreezeLab\Provider\BitcoinProviders;
    use PayCryptoMe\Primitives\FreezeLab\Provider\HmacSha512;
    use PayCryptoMe\Primitives\FreezeLab\Provider\PointAdditionOutcome;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Ripemd160;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Secp256k1PointOperations;
    use PayCryptoMe\Primitives\FreezeLab\Provider\SegwitV0KeyHashEncoder;
    use PayCryptoMe\Primitives\FreezeLab\Provider\Sha256;
    use const PayCryptoMe\Primitives\FreezeLab\Internal\Shared\SECP256K1_N_BIN;

    // Pre-verified real crypto vectors (Simplito 1.0.13 + Tuupola 2.2.0 PhpEncoder).
    const REAL_TV1_XPUB = 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8';
    const REAL_TV1_EXPECTED_ADDR = '13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw';
    const REAL_TV1_BAD_CHECKSUM = 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet7';

    const REAL_BIP44_TPUB_HARDENED_ANCESTRY = 'tpubDDfL2NTwFPJYae4hLev6qSEJNWB7of1mJreoK32H1t96fLTbDXho74vzuSG56div6cLQHkNjiDpmz5AX1xYsRQeAmLHTjGkS16psNfh4WCC';
    const REAL_BIP44_TPUB_EXPECTED_ADDR = 'mgiHMN7dJsANUWwLfgbiw7hc4kR5xMjPhw';

    const REAL_OFF_CURVE_XPUB = 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gYym6yCVZtiQKSpLUqpuy2xafsZZR8vydJmD1kZ1yXu2LotCeeYJ';
    const REAL_UNKNOWN_VER_OFF_CURVE = 'pGoh3VSiBwoWmRoSExKdpxHJBCMF5iacGac3mc7Q7j3RD8AADSrpaVmfhA5z6V2CTDhHeHwhZgyFX5ZkQZBsE9Ba4M8hq93eZ1V5H9Pq8mfLvMF8';
    const REAL_ALL_ONES_BYPASS = '11111111';

    const GENERATOR_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    const DOUBLE_GENERATOR_HEX = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
    const ORDER_MINUS_ONE_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140';
    const COLD_SETUP_BUDGET_BYTES = 131072; // 128 KiB hard ceiling

    // -------------------------------------------------------------------------
    // Lightweight Deterministic Provider Doubles (Zero Crypto/Codec Logic)
    // -------------------------------------------------------------------------

    final class DoubleSha256 implements Sha256
    {
        public int $calls = 0;
        public ?string $lastInput = null;

        public function __construct(
            public readonly string $label = 'freeze-double-sha256',
            private readonly ?FailureReason $throwPrimitives = null,
            private readonly bool $throwVendor = false,
        ) {}

        public function hash(#[\SensitiveParameter] mixed $bytes): string
        {
            ++$this->calls;
            if (!is_string($bytes)) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if ($this->throwPrimitives !== null) {
                throw new PrimitivesException($this->throwPrimitives);
            }
            if ($this->throwVendor) {
                throw new \RuntimeException('SECRET_VENDOR_SHA256_FAULT');
            }
            $this->lastInput = $bytes;
            return hash('sha256', $this->label . "\0" . $bytes, true);
        }
    }

    final class DoubleRipemd160 implements Ripemd160
    {
        public int $calls = 0;

        public function __construct(
            public readonly string $label = 'freeze-double-ripemd160',
            private readonly ?FailureReason $throwPrimitives = null,
        ) {}

        public function hash(#[\SensitiveParameter] mixed $bytes): string
        {
            ++$this->calls;
            if (!is_string($bytes)) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if ($this->throwPrimitives !== null) {
                throw new PrimitivesException($this->throwPrimitives);
            }
            return substr(hash('sha256', $this->label . "\0" . $bytes, true), 0, 20);
        }
    }

    final class DoubleHmacSha512 implements HmacSha512
    {
        public int $calls = 0;

        /** @param array<int, string> $forcedLeftByCall */
        public function __construct(
            public readonly string $label = 'freeze-double-hmac512',
            private readonly array $forcedLeftByCall = [],
            private readonly ?FailureReason $throwPrimitives = null,
            private readonly bool $throwVendor = false,
        ) {}

        public function mac(#[\SensitiveParameter] mixed $key, #[\SensitiveParameter] mixed $data): string
        {
            ++$this->calls;
            if (!is_string($key) || !is_string($data)) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if ($this->throwPrimitives !== null) {
                throw new PrimitivesException($this->throwPrimitives);
            }
            if ($this->throwVendor) {
                throw new \RuntimeException('SECRET_VENDOR_HMAC_FAULT');
            }
            $raw = hash('sha512', $this->label . "\0" . $key . "\0" . $data, true);
            $left = $this->forcedLeftByCall[$this->calls] ?? ("\x01" . substr($raw, 1, 31));
            return $left . substr($raw, 32, 32);
        }
    }

    final class DoubleSecp256k1 implements Secp256k1PointOperations
    {
        public const string BAD_POINT_33 = "\x02\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde\xde";
        public int $admitCalls = 0;
        public int $addScalarCalls = 0;

        public function __construct(
            public readonly string $label = 'freeze-double-secp256k1',
            private readonly int $infinityOnCall = 0,
            private readonly ?FailureReason $throwOnAdmit = null,
            private readonly ?FailureReason $throwOnAddScalar = null,
            private readonly bool $throwVendorOnAdmit = false,
        ) {}

        public function admit(#[\SensitiveParameter] mixed $compressedPublicKey): string
        {
            ++$this->admitCalls;
            if ($this->throwOnAdmit !== null) {
                throw new PrimitivesException($this->throwOnAdmit);
            }
            if ($this->throwVendorOnAdmit) {
                throw new \RuntimeException('SECRET_VENDOR_ECC_FAULT');
            }
            return $this->validateCompressedPoint($compressedPublicKey);
        }

        public function addScalar(
            #[\SensitiveParameter] mixed $compressedPublicKey,
            #[\SensitiveParameter] mixed $tweak,
        ): PointAdditionOutcome {
            ++$this->addScalarCalls;
            if ($this->throwOnAddScalar !== null) {
                throw new PrimitivesException($this->throwOnAddScalar);
            }
            if (!is_string($tweak) || strlen($tweak) !== 32 || strcmp($tweak, SECP256K1_N_BIN) >= 0) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            $canonical = $this->validateCompressedPoint($compressedPublicKey);
            if ($this->infinityOnCall > 0 && $this->addScalarCalls === $this->infinityOnCall) {
                return PointAdditionOutcome::infinity();
            }
            if ($tweak === str_repeat("\x00", 32)) {
                return PointAdditionOutcome::finite($canonical);
            }
            return PointAdditionOutcome::finite("\x02" . hash('sha256', $this->label . "\0" . $canonical . $tweak, true));
        }

        private function validateCompressedPoint(#[\SensitiveParameter] mixed $compressedPublicKey): string
        {
            if (
                !is_string($compressedPublicKey)
                || strlen($compressedPublicKey) !== 33
                || ($compressedPublicKey[0] !== "\x02" && $compressedPublicKey[0] !== "\x03")
                || $compressedPublicKey === self::BAD_POINT_33
            ) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            return '' . $compressedPublicKey;
        }
    }

    final class DoubleBase58Check implements Base58Check
    {
        public int $decodeCalls = 0;
        public int $encodeCalls = 0;

        public function __construct(
            public readonly string $label = 'freeze-double-b58',
            private readonly ?FailureReason $throwOnDecode = null,
            private readonly ?FailureReason $throwOnEncode = null,
            private readonly bool $throwVendorOnDecode = false,
            private readonly ?string $forcedEncodeOutput = null,
        ) {}

        /**
         * Packs a raw binary payload into a 157-byte printable ASCII double token ('k' + hex)
         * so tests exercise real 78-byte binary BIP32 parsing in admitKey with zero Base58 math.
         */
        public static function wrapRawPayload(string $rawBytes): string
        {
            return 'k' . bin2hex($rawBytes);
        }

        public function decode(#[\SensitiveParameter] mixed $text): string
        {
            ++$this->decodeCalls;
            if ($this->throwOnDecode !== null) {
                throw new PrimitivesException($this->throwOnDecode);
            }
            if ($this->throwVendorOnDecode) {
                throw new \RuntimeException('SECRET_VENDOR_B58_FAULT');
            }
            if (!is_string($text) || $text === '' || strlen($text) > 160) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            if ($text[0] === 'k' && strlen($text) >= 3 && (strlen($text) % 2 === 1)) {
                $hex = substr($text, 1);
                if (ctype_xdigit($hex)) {
                    $bin = hex2bin($hex);
                    if (is_string($bin) && $bin !== '') {
                        return $bin;
                    }
                }
            }
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        public function encode(#[\SensitiveParameter] mixed $payload): string
        {
            ++$this->encodeCalls;
            if ($this->throwOnEncode !== null) {
                throw new PrimitivesException($this->throwOnEncode);
            }
            if (!is_string($payload) || $payload === '' || strlen($payload) > 78) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            return $this->forcedEncodeOutput ?? '123456789ABCDEFGHJKLMNPQRSTUVWXYZ1';
        }
    }

    final class DoubleSegwitV0Encoder implements SegwitV0KeyHashEncoder
    {
        public int $encodeCalls = 0;

        public function __construct(
            public readonly string $label = 'freeze-double-segwit-v0',
            private readonly ?FailureReason $throwOnEncode = null,
            private readonly ?string $forcedEncodeOutput = null,
        ) {}

        public function encode(mixed $hrp, #[\SensitiveParameter] mixed $program): string
        {
            ++$this->encodeCalls;
            if ($this->throwOnEncode !== null) {
                throw new PrimitivesException($this->throwOnEncode);
            }
            if (!is_string($hrp) || preg_match('/\A[a-z0-9]{1,83}\z/', $hrp) !== 1 || !is_string($program) || strlen($program) !== 20) {
                throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
            }
            return $this->forcedEncodeOutput ?? ($hrp . '1qqpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9');
        }
    }

    // -------------------------------------------------------------------------
    // Helpers for BIP32 78-Byte Raw Envelopes, Canary Scans & Stats
    // -------------------------------------------------------------------------

    function makeBip32Envelope(
        string $versionHex = '0488b21e',
        int $depth = 0,
        string $parentFp = "\x00\x00\x00\x00",
        int $childNum = 0,
        ?string $chainCode = null,
        ?string $pubKey33 = null,
    ): string {
        $verBin = hex2bin($versionHex);
        if (!is_string($verBin) || strlen($verBin) !== 4) {
            throw new \LogicException('Invalid fixture versionHex');
        }
        $cc = $chainCode ?? str_repeat("\x11", 32);
        $pk = $pubKey33 ?? ("\x02" . str_repeat("\x22", 32));
        $raw78 = $verBin . chr($depth) . $parentFp . pack('N', $childNum) . $cc . $pk;
        return DoubleBase58Check::wrapRawPayload($raw78);
    }

    function makeDoubleProviders(
        ?Sha256 $sha = null,
        ?Ripemd160 $ripe = null,
        ?HmacSha512 $hmac = null,
        ?Secp256k1PointOperations $ecc = null,
        ?Base58Check $b58 = null,
        ?SegwitV0KeyHashEncoder $segwit = null,
    ): BitcoinProviders {
        $providers = BitcoinProviders::explicit(
            $sha ?? new DoubleSha256(),
            $ripe ?? new DoubleRipemd160(),
            $hmac ?? new DoubleHmacSha512(),
            $ecc ?? new DoubleSecp256k1(),
            $b58 ?? new DoubleBase58Check(),
        );
        return $segwit !== null ? $providers->withSegwitV0KeyHashEncoder($segwit) : $providers;
    }

    /**
     * Qualification-only internal binding into DerivePublicAddress::fromPack for M07 profile testing,
     * preserving DerivePublicAddress's exact frozen 7-method public reflection surface.
     *
     * @return \Closure(BitcoinProviders): DerivePublicAddress
     */
    function m07FacadeBuilder(): \Closure
    {
        $bound = \Closure::bind(
            static fn (ProtocolPack $pack, BitcoinProviders $providers): DerivePublicAddress => DerivePublicAddress::fromPack($pack, $providers),
            null,
            DerivePublicAddress::class,
        );
        if (!$bound instanceof \Closure) {
            throw new \LogicException('Unable to bind M07 qualification closure');
        }
        return static fn (BitcoinProviders $providers): DerivePublicAddress => $bound(BitcoinPackBuilder::buildBitcoinM07Pack(), $providers);
    }

    /**
     * Recursively inspects an exception's message, trace string, and raw getTrace() frames
     * to assert zero canary substring exposure under zend.exception_ignore_args=0.
     *
     * @param list<string> $canaries
     */
    function assertZeroCanaryLeak(\Throwable $e, array $canaries): bool
    {
        $haystacks = [$e->getMessage(), $e->getTraceAsString()];
        $walk = static function (mixed $node, int $depth = 0) use (&$walk, &$haystacks): void {
            if ($depth > 20) {
                return;
            }
            if ($node instanceof \SensitiveParameterValue) {
                // Redacted wrapper itself must never expose its inner value when cast or inspected as class name.
                $haystacks[] = $node::class;
                return;
            }
            if (is_string($node)) {
                $haystacks[] = $node;
                return;
            }
            if (is_int($node) || is_float($node)) {
                $haystacks[] = (string) $node;
                return;
            }
            if (is_array($node)) {
                foreach ($node as $k => $v) {
                    if (is_string($k)) {
                        $haystacks[] = $k;
                    }
                    $walk($v, $depth + 1);
                }
            }
        };
        $walk($e->getTrace());

        foreach ($haystacks as $text) {
            foreach ($canaries as $canary) {
                if (str_contains($text, $canary)) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * @param list<int|float> $values
     */
    function percentileValue(array $values, float $p): float
    {
        sort($values, SORT_NUMERIC);
        $n = count($values);
        if ($n === 0) {
            return 0.0;
        }
        $idx = (int) floor(($n - 1) * $p);
        return (float) $values[$idx];
    }

    /**
     * Parses mandatory --real-vendor=<path> CLI flag. Exits 1 immediately if missing or invalid.
     *
     * @param list<string> $argvList
     */
    function requireRealVendorAutoloadPath(array $argvList): string
    {
        $vendorDir = null;
        $count = count($argvList);
        for ($i = 1; $i < $count; ++$i) {
            $arg = $argvList[$i];
            if (str_starts_with($arg, '--real-vendor=')) {
                $vendorDir = substr($arg, strlen('--real-vendor='));
                break;
            }
            if ($arg === '--real-vendor' && isset($argvList[$i + 1])) {
                $vendorDir = $argvList[$i + 1];
                break;
            }
        }

        if ($vendorDir === null || $vendorDir === '') {
            fwrite(
                STDERR,
                "ERROR: Mandatory --real-vendor=<path> flag omitted. Provide path to installed vendor directory.\n",
            );
            exit(1);
        }

        $autoloadFile = rtrim($vendorDir, '/') . '/autoload.php';
        if (!is_file($autoloadFile)) {
            fwrite(
                STDERR,
                "ERROR: Mandatory real-vendor autoloader not found at '{$autoloadFile}'.\n",
            );
            exit(1);
        }

        return $autoloadFile;
    }

    // =========================================================================
    // Execute All 9 Mandatory Verification Suites
    // =========================================================================

    /** @var list<string> $cliArgv */
    $cliArgv = isset($argv) && is_array($argv) ? array_values(array_map('strval', $argv)) : [];
    $realVendorAutoload = requireRealVendorAutoloadPath($cliArgv);

    // Install strict PHP error handler so any E_DEPRECATED / E_WARNING / E_NOTICE fails immediately.
    set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
        if ((error_reporting() & $severity) === 0) {
            return false;
        }
        throw new \ErrorException($message, 0, $severity, $file, $line);
    });

    $counts = [
        'suite1_reflection' => 0,
        'suite2_o06_precedence' => 0,
        'suite3_provider_wiring' => 0,
        'suite4_networks' => 0,
        'suite5_inspection' => 0,
        'suite6_serialization' => 0,
        'suite7_weak_caller' => 0,
        'suite8_cold_budget' => 0,
        'suite9_real_vendor' => 0,
    ];

    $assertCheck = static function (string $suite, string $label, bool $ok) use (&$counts): void {
        if (!$ok) {
            throw new \LogicException("[{$suite}] Assertion failed: {$label}");
        }
        ++$counts[$suite];
    };

    $assertRejects = static function (
        string $suite,
        string $label,
        FailureReason $expected,
        callable $fn,
    ) use ($assertCheck): PrimitivesException {
        try {
            $fn();
        } catch (PrimitivesException $e) {
            if ($e->reason !== $expected) {
                throw new \LogicException(
                    "[{$suite}] {$label} expected {$expected->value}, got {$e->reason->value}",
                );
            }
            if ($e->getMessage() !== $expected->value || $e->getCode() !== 0 || $e->getPrevious() !== null) {
                throw new \LogicException("[{$suite}] {$label} violated fixed safe PrimitivesException contract");
            }
            if ($expected !== FailureReason::INVALID_DEFINITION && $e->setupDiagnostic !== null) {
                throw new \LogicException("[{$suite}] {$label} leaked non-null SetupDiagnostic outside INVALID_DEFINITION");
            }
            $assertCheck($suite, $label, true);
            return $e;
        }
        throw new \LogicException("[{$suite}] {$label} unexpectedly succeeded (expected {$expected->value})");
    };

    $buildM07 = m07FacadeBuilder();

    // -------------------------------------------------------------------------
    // SUITE 1: Exact Reflection & Structural Guardrails (D1–D6, G4, G6, G14)
    // -------------------------------------------------------------------------

    $reFailure = new \ReflectionEnum(FailureReason::class);
    $assertCheck('suite1_reflection', 'FailureReason string-backed 10 cases', (string) $reFailure->getBackingType() === 'string' && count(FailureReason::cases()) === 10);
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
    foreach ($expectedReasons as $caseName => $caseVal) {
        $assertCheck(
            'suite1_reflection',
            "FailureReason::{$caseName}",
            $reFailure->hasCase($caseName) && FailureReason::from($caseVal)->name === $caseName,
        );
    }

    $rcDiag = new \ReflectionClass(SetupDiagnostic::class);
    $assertCheck('suite1_reflection', 'SetupDiagnostic final readonly + private ctor', $rcDiag->isFinal() && $rcDiag->isReadOnly() && $rcDiag->getConstructor()?->isPrivate() === true);
    $rmDiagCreate = $rcDiag->getMethod('create');
    $assertCheck('suite1_reflection', 'SetupDiagnostic::create 9 params', count($rmDiagCreate->getParameters()) === 9);
    foreach ($rmDiagCreate->getParameters() as $p) {
        $assertCheck(
            'suite1_reflection',
            "SetupDiagnostic::create(\${$p->getName()}) mixed + SensitiveParameter",
            (string) $p->getType() === 'mixed' && $p->getAttributes(\SensitiveParameter::class) !== [],
        );
    }
    $expectedAllowedFields = [
        'id', 'contract', 'inputs', 'parameters', 'outputs', 'steps', 'target', 'set', 'at', 'composition', 'root', 'targets', 'limits',
        'protocolId', 'revisionId', 'maxSecurityTier', 'networkSchema', 'networks', 'capabilities', 'contracts', 'projections',
        'flows', 'routeSpecs', 'requiredProviderContracts', 'preludeLabel', 'assemblyLimits', 'providerBindings', 'entries',
    ];
    $assertCheck(
        'suite1_reflection',
        'SetupDiagnostic::ALLOWED_FIELDS includes all 13 Candidate A + 15 pack/pair-list fields',
        SetupDiagnostic::ALLOWED_FIELDS === $expectedAllowedFields
            && array_reduce(
                $expectedAllowedFields,
                static fn (bool $ok, string $f): bool => $ok && SetupDiagnostic::create(field: $f)->field === $f,
                true,
            ),
    );

    $rcEx = new \ReflectionClass(PrimitivesException::class);
    $assertCheck(
        'suite1_reflection',
        'PrimitivesException final extends RuntimeException without detailCode',
        $rcEx->isFinal()
            && $rcEx->getParentClass()?->getName() === \RuntimeException::class
            && !$rcEx->hasProperty('detailCode')
            && $rcEx->getProperty('reason')->isReadOnly()
            && $rcEx->getProperty('setupDiagnostic')->isReadOnly()
            && count($rcEx->getConstructor()?->getParameters() ?? []) === 2,
    );

    $rcPolicy = new \ReflectionClass(AddressPolicy::class);
    $assertCheck(
        'suite1_reflection',
        'AddressPolicy final private ctor + 3 constants',
        $rcPolicy->isFinal()
            && $rcPolicy->getConstructor()?->isPrivate() === true
            && AddressPolicy::ALL === ['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'],
    );

    $rcNet = new \ReflectionClass(NetworkDefinition::class);
    $netPubMethods = array_map(static fn (\ReflectionMethod $m): string => $m->getName(), $rcNet->getMethods(\ReflectionMethod::IS_PUBLIC));
    sort($netPubMethods);
    $assertCheck(
        'suite1_reflection',
        'NetworkDefinition pure final readonly without FieldProjectable (implements Serializable)',
        $rcNet->isFinal()
            && $rcNet->isReadOnly()
            && $rcNet->getConstructor()?->isPrivate() === true
            && $rcNet->getInterfaceNames() === [\Serializable::class]
            && $netPubMethods === [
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
    );

    $rcNets = new \ReflectionClass(NetworkDefinitions::class);
    $netsPubMethods = array_map(static fn (\ReflectionMethod $m): string => $m->getName(), $rcNets->getMethods(\ReflectionMethod::IS_PUBLIC));
    sort($netsPubMethods);
    $assertCheck(
        'suite1_reflection',
        'NetworkDefinitions closed shipped() with NO mainnet()/testnet() methods (M02 O05)',
        $rcNets->isFinal()
            && $rcNets->isReadOnly()
            && $rcNets->getConstructor()?->isPrivate() === true
            && !$rcNets->hasMethod('mainnet')
            && !$rcNets->hasMethod('testnet')
            && $netsPubMethods === [
                '__serialize',
                '__unserialize',
                'get',
                'identifiers',
                'resolveEquivalent',
                'serialize',
                'shipped',
                'unserialize',
            ],
    );

    $rcRes = new \ReflectionClass(PublicAddressResult::class);
    $resCtorParams = array_map(
        static fn (\ReflectionParameter $p): string => $p->getName(),
        $rcRes->getConstructor()?->getParameters() ?? [],
    );
    $resPubProps = array_map(
        static fn (\ReflectionProperty $p): string => $p->getName(),
        $rcRes->getProperties(\ReflectionProperty::IS_PUBLIC),
    );
    sort($resPubProps);
    $assertCheck(
        'suite1_reflection',
        'PublicAddressResult final readonly validated public __construct(4 params) matching M02 O01/C4/C6',
        $rcRes->isFinal()
            && $rcRes->isReadOnly()
            && $rcRes->implementsInterface(\Serializable::class)
            && $rcRes->getConstructor()?->isPublic() === true
            && $resCtorParams === ['address', 'networkId', 'policy', 'relativePath']
            && $resPubProps === ['address', 'networkId', 'policy', 'relativePath']
            && !$rcRes->hasProperty('compressedPublicKeyHex')
            && !$rcRes->hasProperty('depth'),
    );

    foreach ([
        StepInspectionView::class => ['clearsSensitivity', 'tier2DoubleLabel'],
        RouteInspectionView::class => ['bindingSetId', 'targetsDigest', 'occurrenceCompositionMap', 'provenance'],
        AssemblyInspectionView::class => ['capabilityDoubles'],
    ] as $inspClass => $forbiddenProps) {
        $rcInsp = new \ReflectionClass($inspClass);
        $assertCheck('suite1_reflection', "{$rcInsp->getShortName()} final readonly public ctor", $rcInsp->isFinal() && $rcInsp->isReadOnly() && $rcInsp->getConstructor()?->isPublic() === true);
        foreach ($forbiddenProps as $propName) {
            $assertCheck('suite1_reflection', "{$rcInsp->getShortName()} omits {$propName}", !$rcInsp->hasProperty($propName));
        }
    }

    $providerSensitivitySpec = [
        Sha256::class => ['hash' => ['bytes' => true]],
        Ripemd160::class => ['hash' => ['bytes' => true]],
        HmacSha512::class => ['mac' => ['key' => true, 'data' => true]],
        Secp256k1PointOperations::class => [
            'admit' => ['compressedPublicKey' => true],
            'addScalar' => ['compressedPublicKey' => true, 'tweak' => true],
        ],
        Base58Check::class => [
            'decode' => ['text' => true],
            'encode' => ['payload' => true],
        ],
        SegwitV0KeyHashEncoder::class => [
            'encode' => ['hrp' => false, 'program' => true],
        ],
    ];
    foreach ($providerSensitivitySpec as $iface => $methodsSpec) {
        $rcIface = new \ReflectionClass($iface);
        $assertCheck('suite1_reflection', "{$rcIface->getShortName()} is interface", $rcIface->isInterface());
        foreach ($methodsSpec as $mName => $paramSpec) {
            $rm = $rcIface->getMethod($mName);
            $assertCheck('suite1_reflection', "{$rcIface->getShortName()}::{$mName} returns string/PointAdditionOutcome", $rm->hasReturnType());
            foreach ($rm->getParameters() as $p) {
                $pName = $p->getName();
                $expectSens = $paramSpec[$pName] ?? null;
                $hasSens = $p->getAttributes(\SensitiveParameter::class) !== [];
                $assertCheck(
                    'suite1_reflection',
                    "{$rcIface->getShortName()}::{$mName}(\${$pName}) mixed + SensitiveParameter=" . ($expectSens === true ? 'true' : 'false'),
                    (string) $p->getType() === 'mixed' && $expectSens === $hasSens,
                );
            }
        }
    }

    $rcOutcome = new \ReflectionClass(PointAdditionOutcome::class);
    $assertCheck(
        'suite1_reflection',
        'PointAdditionOutcome final readonly private ctor + finite(mixed #SensitiveParameter)/infinity()',
        $rcOutcome->isFinal()
            && $rcOutcome->isReadOnly()
            && $rcOutcome->getConstructor()?->isPrivate() === true
            && (string) $rcOutcome->getMethod('finite')->getParameters()[0]->getType() === 'mixed'
            && $rcOutcome->getMethod('finite')->getParameters()[0]->getAttributes(\SensitiveParameter::class) !== []
            && $rcOutcome->hasMethod('infinity'),
    );

    $rcProviders = new \ReflectionClass(BitcoinProviders::class);
    $assertCheck(
        'suite1_reflection',
        'BitcoinProviders final readonly + immutable 5-arg explicit() + nullable segwitV0KeyHashEncoder()',
        $rcProviders->isFinal()
            && $rcProviders->isReadOnly()
            && $rcProviders->getConstructor()?->isPrivate() === true
            && count($rcProviders->getMethod('explicit')->getParameters()) === 5
            && $rcProviders->getMethod('segwitV0KeyHashEncoder')->getReturnType()?->allowsNull() === true,
    );

    $rcDerive = new \ReflectionClass(DerivePublicAddress::class);
    $derivePubMethods = array_map(static fn (\ReflectionMethod $m): string => $m->getName(), $rcDerive->getMethods(\ReflectionMethod::IS_PUBLIC));
    sort($derivePubMethods);
    $rmDerive = $rcDerive->getMethod('derive');
    $deriveParams = $rmDerive->getParameters();
    $rmInspRoute = $rcDerive->getMethod('inspectRoute');
    $inspRouteParams = $rmInspRoute->getParameters();
    $assertCheck(
        'suite1_reflection',
        'DerivePublicAddress exact 7 public methods & frozen D2 signatures',
        $rcDerive->isFinal()
            && $rcDerive->isReadOnly()
            && $rcDerive->getConstructor()?->isPrivate() === true
            && $derivePubMethods === [
                '__serialize',
                '__unserialize',
                'default',
                'derive',
                'inspect',
                'inspectRoute',
                'serialize',
                'unserialize',
                'withProviders',
            ]
            && count($deriveParams) === 4
            && (string) $deriveParams[0]->getType() === 'mixed'
            && $deriveParams[0]->getAttributes(\SensitiveParameter::class) !== []
            && (string) $deriveParams[1]->getType() === 'mixed'
            && $deriveParams[1]->getAttributes(\SensitiveParameter::class) !== []
            && (string) $deriveParams[2]->getType() === NetworkDefinition::class
            && $deriveParams[2]->getAttributes(\SensitiveParameter::class) === []
            && (string) $deriveParams[3]->getType() === 'mixed'
            && (string) $rmDerive->getReturnType() === PublicAddressResult::class
            && count($inspRouteParams) === 2
            && (string) $inspRouteParams[0]->getType() === NetworkDefinition::class
            && (string) $inspRouteParams[1]->getType() === 'mixed'
            && (string) $rmInspRoute->getReturnType() === RouteInspectionView::class
            && (string) $rcDerive->getMethod('withProviders')->getParameters()[0]->getType() === BitcoinProviders::class,
    );

    // Self-audit source tokens on model/adapter namespaces (excluding this Probe test-runner block):
    // 0 Bitcoin* symbols in Internal\Shared, 0 class_alias / decoded: / fixture-key / addScalarOutcome / out-of-scope symbols.
    $selfSource = (string) file_get_contents(__FILE__);
    $sharedStart = strpos($selfSource, 'namespace PayCryptoMe\\Primitives\\FreezeLab\\Internal\\Shared {');
    $bitcoinStart = strpos($selfSource, 'namespace PayCryptoMe\\Primitives\\FreezeLab\\Internal\\Bitcoin {');
    $probeStart = strpos($selfSource, 'namespace PayCryptoMe\\Primitives\\FreezeLab\\Probe {');
    $assertCheck(
        'suite1_reflection',
        'Internal\\Shared and Probe blocks located for self-audit',
        is_int($sharedStart) && is_int($bitcoinStart) && is_int($probeStart) && $bitcoinStart > $sharedStart && $probeStart > $bitcoinStart,
    );
    $sharedSlice = substr($selfSource, (int) $sharedStart, (int) $bitcoinStart - (int) $sharedStart);
    $sharedTokens = token_get_all("<?php\n" . $sharedSlice);
    $sharedHasBitcoin = false;
    foreach ($sharedTokens as $tok) {
        if (is_array($tok) && $tok[0] !== T_COMMENT && $tok[0] !== T_DOC_COMMENT && stripos($tok[1], 'bitcoin') !== false) {
            $sharedHasBitcoin = true;
            break;
        }
    }
    $assertCheck('suite1_reflection', 'Zero Bitcoin* tokens in Internal\\Shared (Guardrail #3)', !$sharedHasBitcoin);

    $modelSlice = substr($selfSource, 0, (int) $probeStart);
    $modelNonCommentText = '';
    foreach (token_get_all($modelSlice) as $tok) {
        if (is_array($tok)) {
            if ($tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT) {
                continue;
            }
            $modelNonCommentText .= ' ' . $tok[1];
        }
    }
    foreach ([
        'class_alias',
        'decoded:',
        'fixture-key',
        'malformed-key:',
        'addScalarOutcome',
        'VIEW_ONLY',
        'SECRET',
        'clearsSensitivity',
        'Taproot',
        'XOnly',
        'Monero',
        'BitcoinCash',
    ] as $bannedToken) {
        $assertCheck('suite1_reflection', "Zero '{$bannedToken}' in FreezeLab model/adapter code (G13/G14/G17)", !str_contains($modelNonCommentText, $bannedToken));
    }

    // -------------------------------------------------------------------------
    // SUITE 2: Exact O06 Precedence Matrix (1 -> 4b -> 11), CoreProviderBridge (G11), BIP44 (G16)
    // -------------------------------------------------------------------------

    $shippedNetworks = NetworkDefinitions::shipped();
    $mainnet = $shippedNetworks->get('mainnet');
    $testnet = $shippedNetworks->get('testnet');
    $signetEntries = [
        ['identifier', 'signet'],
        ['p2pkhVersion', '6f'],
        ['p2shVersion', 'c4'],
        ['segwitHrp', 'tb'],
        ['publicVersions', [
            ['043587cf', AddressPolicy::P2PKH],
            ['044a5262', AddressPolicy::P2SH_P2WPKH],
            ['045f1cf6', AddressPolicy::P2WPKH],
        ]],
    ];
    $signet = NetworkDefinition::fromEntries($signetEntries);
    $conflictingMainnet = NetworkDefinition::fromEntries([
        ['identifier', 'mainnet'],
        ['p2pkhVersion', '6f'], // conflicts with shipped '00'
        ['p2shVersion', '05'],
        ['segwitHrp', 'bc'],
        ['publicVersions', [
            ['0488b21e', AddressPolicy::P2PKH],
            ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
            ['04b24746', AddressPolicy::P2WPKH],
        ]],
    ]);

    $m06DoubleService = DerivePublicAddress::withProviders(makeDoubleProviders());
    $m07DoubleService = $buildM07(makeDoubleProviders(segwit: new DoubleSegwitV0Encoder()));

    // Stage 1a: Non-NetworkDefinition -> native \TypeError with ZERO SensitiveParameter canary leak!
    $keyCanary = 'CANARY_XPUB_SECRET_VALUE_987654321';
    $pathCanary = 'CANARY_RELPATH_SECRET_77665544';
    $dynamicDerive = [$m06DoubleService, 'derive'];
    $caughtTypeError = false;
    try {
        /** @var callable $dynamicDerive */
        $dynamicDerive($keyCanary, [$pathCanary], 'mainnet', AddressPolicy::P2PKH);
    } catch (\TypeError $te) {
        $caughtTypeError = true;
        $assertCheck(
            'suite2_o06_precedence',
            'Stage 1 non-NetworkDefinition throws TypeError with 0 canary leakage in message/trace',
            assertZeroCanaryLeak($te, ['CANARY_XPUB_SECRET', 'CANARY_RELPATH_SECRET']),
        );
    }
    $assertCheck('suite2_o06_precedence', 'Stage 1 TypeError actually thrown', $caughtTypeError);

    // Stage 1b: Unadmitted network ('signet') & conflicting network ('mainnet' wrong byte) precede Stage 2 path bounds.
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 1 signet precedes Stage 2 empty path -> UNSUPPORTED_INTENT',
        FailureReason::UNSUPPORTED_INTENT,
        static fn (): PublicAddressResult => $m06DoubleService->derive('', [], $signet, 'foo'),
    );
    $conflictingEx = $assertRejects(
        'suite2_o06_precedence',
        'Stage 1 conflicting mainnet precedes Stage 2 empty path -> INVALID_DEFINITION',
        FailureReason::INVALID_DEFINITION,
        static fn (): PublicAddressResult => $m06DoubleService->derive('', [], $conflictingMainnet, 'foo'),
    );
    $assertCheck('suite2_o06_precedence', 'Conflicting network carries SetupDiagnostic', $conflictingEx->setupDiagnostic instanceof SetupDiagnostic);

    // Stage 2 before Stage 3 (G1 fix): [] relativePath + unknown 'foo' policy -> PATH_BOUNDS!
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 2 [] relativePath + unknown foo policy -> PATH_BOUNDS (G1)',
        FailureReason::PATH_BOUNDS,
        static fn (): PublicAddressResult => $m06DoubleService->derive(makeBip32Envelope(), [], $mainnet, 'foo'),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 2 >255 path elements + unknown foo policy -> PATH_BOUNDS',
        FailureReason::PATH_BOUNDS,
        static fn (): PublicAddressResult => $m06DoubleService->derive(makeBip32Envelope(), array_fill(0, 256, 0), $mainnet, 'foo'),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 2 hardened index 0x80000000 in path + unknown foo policy -> PATH_BOUNDS',
        FailureReason::PATH_BOUNDS,
        static fn (): PublicAddressResult => $m06DoubleService->derive(makeBip32Envelope(), [2147483648], $mainnet, 'foo'),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 2 associative array path + unknown foo policy -> PATH_BOUNDS',
        FailureReason::PATH_BOUNDS,
        static fn (): PublicAddressResult => $m06DoubleService->derive(makeBip32Envelope(), ['idx' => 0], $mainnet, 'foo'),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 2 non-array relativePath + unknown foo policy -> MALFORMED_INPUT',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $m06DoubleService->derive(makeBip32Envelope(), '0/1', $mainnet, 'foo'),
    );

    // Direct ExtendedPublicKeyRequest Stage 2 partition parity: non-array -> MALFORMED_INPUT, invalid list/bounds -> BOUNDS_EXCEEDED.
    foreach ([
        'non-array' => ['0/1', CoreFailureReason::MALFORMED_INPUT],
        'empty-list' => [[], CoreFailureReason::BOUNDS_EXCEEDED],
        'assoc-map' => [['idx' => 0], CoreFailureReason::BOUNDS_EXCEEDED],
        'over-255' => [array_fill(0, 256, 0), CoreFailureReason::BOUNDS_EXCEEDED],
        'non-int-elem' => [['0'], CoreFailureReason::BOUNDS_EXCEEDED],
        'negative-elem' => [[-1], CoreFailureReason::BOUNDS_EXCEEDED],
        'hardened-elem' => [[2147483648], CoreFailureReason::BOUNDS_EXCEEDED],
    ] as $reqCase => [$badReqPath, $expectedCoreReason]) {
        $reqMatched = false;
        try {
            new ExtendedPublicKeyRequest('mainnet', AddressPolicy::P2PKH, makeBip32Envelope(), $badReqPath);
        } catch (CoreException $ce) {
            $reqMatched = $ce->reason === $expectedCoreReason;
        }
        $assertCheck('suite2_o06_precedence', "ExtendedPublicKeyRequest Stage 2 partition ({$reqCase})", $reqMatched);
    }

    // Stage 3 before Stage 4 / Stage 7: unknown 'foo' policy + invalid point -> UNSUPPORTED_INTENT (0 provider calls).
    $spyB58Stage3 = new DoubleBase58Check();
    $spyEccStage3 = new DoubleSecp256k1();
    $svcStage3 = DerivePublicAddress::withProviders(makeDoubleProviders(ecc: $spyEccStage3, b58: $spyB58Stage3));
    $badPointXpub = makeBip32Envelope(versionHex: '0488b21e', pubKey33: DoubleSecp256k1::BAD_POINT_33);
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 3 non-string policy + invalid point -> MALFORMED_INPUT',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $svcStage3->derive($badPointXpub, [0], $mainnet, 999),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 3 unknown foo policy + invalid point -> UNSUPPORTED_INTENT before Stage 7',
        FailureReason::UNSUPPORTED_INTENT,
        static fn (): PublicAddressResult => $svcStage3->derive($badPointXpub, [0], $mainnet, 'foo'),
    );
    $assertCheck('suite2_o06_precedence', 'Stage 3 reject executes 0 Base58/ECC calls', $spyB58Stage3->decodeCalls === 0 && $spyEccStage3->admitCalls === 0);

    // Stage 4 before Stage 4b, and Stage 4b before Stage 5 Base58 decode (Base58 spy call count === 0!).
    // Note: PUBLIC-API-FREEZE.md §3.2 defines Stage 4 as non-empty printable non-whitespace ASCII (\x21-\x7e),
    // 1..160 bytes, so empty '', int 0, control/NUL, whitespace, non-ASCII, and >160B fail Stage 4
    // (MALFORMED_INPUT before Stage 4b), while 1..160B printable non-whitespace ASCII strings (both 1-byte '0'
    // and full-length xpubs) pass Stage 4 and hit Stage 4b (UNSUPPORTED_INTENT on M06 inactive routes) with 0 Base58 decode calls.
    $spyB58Stage4 = new DoubleBase58Check();
    $svcStage4M06 = DerivePublicAddress::withProviders(makeDoubleProviders(b58: $spyB58Stage4));
    foreach ([
        'empty-string' => '',
        'int-zero' => 0,
        'nul-byte' => "\x00",
        'non-ascii' => "xpub\x80",
        'whitespace' => 'xpub 0',
        'over-160-bytes' => str_repeat('1', 161),
    ] as $badKeyCase => $badKeyVal) {
        $assertRejects(
            'suite2_o06_precedence',
            "Stage 4 malformed xpub ({$badKeyCase}) + P2WPKH on M06 -> MALFORMED_INPUT before Stage 4b",
            FailureReason::MALFORMED_INPUT,
            static fn (): PublicAddressResult => $svcStage4M06->derive($badKeyVal, [0], $mainnet, AddressPolicy::P2WPKH),
        );
    }
    $assertCheck('suite2_o06_precedence', 'Stage 4 rejects execute 0 Base58 decode calls', $spyB58Stage4->decodeCalls === 0);

    $assertRejects(
        'suite2_o06_precedence',
        'Stage 4b 1-byte ASCII "0" (within 1..160B Stage 4 bound) + P2WPKH on M06 -> UNSUPPORTED_INTENT before Base58 decode',
        FailureReason::UNSUPPORTED_INTENT,
        static fn (): PublicAddressResult => $svcStage4M06->derive('0', [0], $mainnet, AddressPolicy::P2WPKH),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 4b valid-shape xpub + P2WPKH on M06 -> UNSUPPORTED_INTENT before Base58 decode',
        FailureReason::UNSUPPORTED_INTENT,
        static fn (): PublicAddressResult => $svcStage4M06->derive(REAL_TV1_XPUB, [0], $mainnet, AddressPolicy::P2WPKH),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 4b valid-shape xpub + P2SH_P2WPKH on M06 -> UNSUPPORTED_INTENT before Base58 decode',
        FailureReason::UNSUPPORTED_INTENT,
        static fn (): PublicAddressResult => $svcStage4M06->derive(REAL_TV1_XPUB, [0], $mainnet, AddressPolicy::P2SH_P2WPKH),
    );
    $assertCheck('suite2_o06_precedence', 'Stage 4b inactive route reject executes 0 Base58 decode calls', $spyB58Stage4->decodeCalls === 0);

    // Stage 5 (78B length & depth=0 metadata) before Stage 6 (version) & Stage 7 (point).
    $short77 = DoubleBase58Check::wrapRawPayload(str_repeat("\xde", 77));
    $long79 = DoubleBase58Check::wrapRawPayload(str_repeat("\xde", 79));
    $assertRejects('suite2_o06_precedence', 'Stage 5 77B decoded payload -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): PublicAddressResult => $m06DoubleService->derive($short77, [0], $mainnet, AddressPolicy::P2PKH));
    $assertRejects('suite2_o06_precedence', 'Stage 5 79B decoded payload -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): PublicAddressResult => $m06DoubleService->derive($long79, [0], $mainnet, AddressPolicy::P2PKH));

    $depth0NonZeroFp = makeBip32Envelope(versionHex: 'deadbeef', depth: 0, parentFp: "\x00\x00\x00\x01", childNum: 0, pubKey33: DoubleSecp256k1::BAD_POINT_33);
    $depth0NonZeroChild = makeBip32Envelope(versionHex: 'deadbeef', depth: 0, parentFp: "\x00\x00\x00\x00", childNum: 1, pubKey33: DoubleSecp256k1::BAD_POINT_33);
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 5 depth=0 with non-zero parentFingerprint precedes unknown version -> MALFORMED_INPUT',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $m06DoubleService->derive($depth0NonZeroFp, [0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 5 depth=0 with non-zero childNumber precedes unknown version -> MALFORMED_INPUT',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $m06DoubleService->derive($depth0NonZeroChild, [0], $mainnet, AddressPolicy::P2PKH),
    );

    // Stage 6 before Stage 7: unknown 4B version (0xdeadbeef / xprv 0x0488ade4) + invalid point -> UNSUPPORTED_VERSION (0 ECC admit calls!).
    $spyEccStage6 = new DoubleSecp256k1();
    $svcStage6 = DerivePublicAddress::withProviders(makeDoubleProviders(ecc: $spyEccStage6));
    $unknownVerBadPoint = makeBip32Envelope(versionHex: 'deadbeef', depth: 1, parentFp: "\xaa\xbb\xcc\xdd", childNum: 0, pubKey33: "\x04" . str_repeat("\xff", 32));
    $xprvVerBadPoint = makeBip32Envelope(versionHex: '0488ade4', depth: 1, parentFp: "\xaa\xbb\xcc\xdd", childNum: 0, pubKey33: DoubleSecp256k1::BAD_POINT_33);
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 6 unknown 0xdeadbeef version + invalid 0x04 point -> UNSUPPORTED_VERSION',
        FailureReason::UNSUPPORTED_VERSION,
        static fn (): PublicAddressResult => $svcStage6->derive($unknownVerBadPoint, [0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 6 private xprv version + invalid point -> UNSUPPORTED_VERSION',
        FailureReason::UNSUPPORTED_VERSION,
        static fn (): PublicAddressResult => $svcStage6->derive($xprvVerBadPoint, [0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertCheck('suite2_o06_precedence', 'Stage 6 unsupported version executes 0 ECC admit calls', $spyEccStage6->admitCalls === 0);

    // Stage 7 before Stage 8: admitted-but-incompatible policy (p2wpkh on M07 with xpub + invalid point) -> MALFORMED_INPUT!
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 7 admitted-but-incompatible p2wpkh on M07 with xpub + invalid point -> MALFORMED_INPUT before Stage 8',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $m07DoubleService->derive($badPointXpub, [0], $mainnet, AddressPolicy::P2WPKH),
    );
    $badPointTpub = makeBip32Envelope(versionHex: '043587cf', pubKey33: DoubleSecp256k1::BAD_POINT_33);
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 7 cross-network tpub on mainnet p2pkh + invalid point -> MALFORMED_INPUT before Stage 8',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $m06DoubleService->derive($badPointTpub, [0], $mainnet, AddressPolicy::P2PKH),
    );

    // Stage 8 before Stage 9: valid point + incompatible policy/network + depth=255 -> INCOMPATIBLE_INTENT before PATH_BOUNDS!
    $validXpubDepth255 = makeBip32Envelope(versionHex: '0488b21e', depth: 255, parentFp: "\x11\x22\x33\x44", childNum: 5);
    $validTpubDepth255 = makeBip32Envelope(versionHex: '043587cf', depth: 255, parentFp: "\x11\x22\x33\x44", childNum: 5);
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 8 valid xpub (depth=255) + p2wpkh on M07 -> INCOMPATIBLE_INTENT before Stage 9 depth',
        FailureReason::INCOMPATIBLE_INTENT,
        static fn (): PublicAddressResult => $m07DoubleService->derive($validXpubDepth255, [0], $mainnet, AddressPolicy::P2WPKH),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 8 valid tpub (depth=255) + mainnet p2pkh on M06 -> INCOMPATIBLE_INTENT before Stage 9 depth',
        FailureReason::INCOMPATIBLE_INTENT,
        static fn (): PublicAddressResult => $m06DoubleService->derive($validTpubDepth255, [0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 8 valid tpub + mainnet p2pkh -> INCOMPATIBLE_INTENT',
        FailureReason::INCOMPATIBLE_INTENT,
        static fn (): PublicAddressResult => $m06DoubleService->derive(makeBip32Envelope(versionHex: '043587cf'), [0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 8 valid xpub + testnet p2pkh -> INCOMPATIBLE_INTENT',
        FailureReason::INCOMPATIBLE_INTENT,
        static fn (): PublicAddressResult => $m06DoubleService->derive(makeBip32Envelope(versionHex: '0488b21e'), [0], $testnet, AddressPolicy::P2PKH),
    );

    // Stage 9 before Stage 10: depth + count(path) > 255 -> PATH_BOUNDS with 0 HMAC calls; depth=254 + [0] -> succeeds!
    $spyHmacDepth = new DoubleHmacSha512();
    $svcDepth = DerivePublicAddress::withProviders(makeDoubleProviders(hmac: $spyHmacDepth));
    $validXpubDepth254 = makeBip32Envelope(versionHex: '0488b21e', depth: 254, parentFp: "\x11\x22\x33\x44", childNum: 1);
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 9 depth=254 + [0, 1] (256 > 255) -> PATH_BOUNDS',
        FailureReason::PATH_BOUNDS,
        static fn (): PublicAddressResult => $svcDepth->derive($validXpubDepth254, [0, 1], $mainnet, AddressPolicy::P2PKH),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 9 depth=255 + [0] (256 > 255) -> PATH_BOUNDS',
        FailureReason::PATH_BOUNDS,
        static fn (): PublicAddressResult => $svcDepth->derive($validXpubDepth255, [0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertCheck('suite2_o06_precedence', 'Stage 9 depth overflow executes 0 HMAC calls', $spyHmacDepth->calls === 0);

    $resDepth255 = $svcDepth->derive($validXpubDepth254, [0], $mainnet, AddressPolicy::P2PKH);
    $assertCheck(
        'suite2_o06_precedence',
        'Boundary depth=254 + [0] succeeds with relativePath=[0]',
        $resDepth255->relativePath === [0] && $resDepth255->networkId === 'mainnet' && $resDepth255->policy === AddressPolicy::P2PKH,
    );

    // G16: BIP44 hardened ancestry (depth=3, childNumber=0x80000000 and max uint32 0xffffffff) -> succeeds!
    $bip44HardenedXpub = makeBip32Envelope(versionHex: '0488b21e', depth: 3, parentFp: "\xde\xad\xbe\xef", childNum: 0x80000000);
    $bip44MaxUint32Xpub = makeBip32Envelope(versionHex: '0488b21e', depth: 3, parentFp: "\xde\xad\xbe\xef", childNum: 4294967295);
    $resHardened = $m06DoubleService->derive($bip44HardenedXpub, [0, 0], $mainnet, AddressPolicy::P2PKH);
    $resMaxUint32 = $m06DoubleService->derive($bip44MaxUint32Xpub, [0], $mainnet, AddressPolicy::P2PKH);
    $assertCheck(
        'suite2_o06_precedence',
        'G16 BIP44 hardened ancestry childNumber=0x80000000 & 0xffffffff succeed',
        $resHardened->relativePath === [0, 0] && $resMaxUint32->relativePath === [0],
    );

    // Stage 10 CKDpub: tweak === 0 valid, tweak >= n -> INVALID_CHILD (0 addScalar calls), infinity -> INVALID_CHILD (0 post-infinity HASH160).
    $spyShaZeroTweak = new DoubleSha256();
    $svcZeroTweak = DerivePublicAddress::withProviders(
        makeDoubleProviders(
            sha: $spyShaZeroTweak,
            hmac: new DoubleHmacSha512(forcedLeftByCall: [1 => str_repeat("\x00", 32)]),
        ),
    );
    $parentPubKey = "\x03" . str_repeat("\x55", 32);
    $zeroTweakEnvelope = makeBip32Envelope(versionHex: '0488b21e', depth: 1, parentFp: "\x01\x02\x03\x04", childNum: 0, pubKey33: $parentPubKey);
    $zeroTweakRes = $svcZeroTweak->derive($zeroTweakEnvelope, [7], $mainnet, AddressPolicy::P2PKH);
    $assertCheck(
        'suite2_o06_precedence',
        'Stage 10 tweak === 0 succeeds and preserves compressed parent public key (M02 O01)',
        $zeroTweakRes->relativePath === [7] && $spyShaZeroTweak->lastInput === $parentPubKey,
    );

    foreach (['tweak_eq_n' => SECP256K1_N_BIN, 'tweak_gt_n' => str_repeat("\xff", 32)] as $tweakLabel => $badIl) {
        $spyEccN = new DoubleSecp256k1();
        $svcN = DerivePublicAddress::withProviders(
            makeDoubleProviders(
                hmac: new DoubleHmacSha512(forcedLeftByCall: [1 => $badIl]),
                ecc: $spyEccN,
            ),
        );
        $assertRejects(
            'suite2_o06_precedence',
            "Stage 10 {$tweakLabel} -> INVALID_CHILD before ECC addScalar",
            FailureReason::INVALID_CHILD,
            static fn (): PublicAddressResult => $svcN->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH),
        );
        $assertCheck('suite2_o06_precedence', "Stage 10 {$tweakLabel} executes 0 ECC addScalar calls", $spyEccN->addScalarCalls === 0);
    }

    $spyShaInf = new DoubleSha256();
    $svcInf = DerivePublicAddress::withProviders(
        makeDoubleProviders(
            sha: $spyShaInf,
            ecc: new DoubleSecp256k1(infinityOnCall: 1),
        ),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'Stage 10 point at infinity -> INVALID_CHILD',
        FailureReason::INVALID_CHILD,
        static fn (): PublicAddressResult => $svcInf->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertCheck('suite2_o06_precedence', 'Stage 10 infinity aborts before parent fingerprint SHA-256', $spyShaInf->calls === 0);

    // CoreProviderBridge (G11) & PrimitivesException hygiene:
    // 1) INPUT_ADMITTING preserves MALFORMED_INPUT & ENVIRONMENT_FAILURE, remaps unexpected INVALID_DEFINITION -> PROVIDER_FAILURE.
    $svcAdmitMalformed = DerivePublicAddress::withProviders(
        makeDoubleProviders(b58: new DoubleBase58Check(throwOnDecode: FailureReason::MALFORMED_INPUT)),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'G11 CoreProviderBridge INPUT_ADMITTING preserves MALFORMED_INPUT from Base58Check::decode',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $svcAdmitMalformed->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH),
    );

    $svcAdmitEnv = DerivePublicAddress::withProviders(
        makeDoubleProviders(ecc: new DoubleSecp256k1(throwOnAdmit: FailureReason::ENVIRONMENT_FAILURE)),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'G11 CoreProviderBridge INPUT_ADMITTING preserves ENVIRONMENT_FAILURE from ECC::admit',
        FailureReason::ENVIRONMENT_FAILURE,
        static fn (): PublicAddressResult => $svcAdmitEnv->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH),
    );

    $svcAdmitForgedDef = DerivePublicAddress::withProviders(
        makeDoubleProviders(b58: new DoubleBase58Check(throwOnDecode: FailureReason::INVALID_DEFINITION)),
    );
    $assertRejects(
        'suite2_o06_precedence',
        'G11 CoreProviderBridge INPUT_ADMITTING remaps forged INVALID_DEFINITION -> PROVIDER_FAILURE',
        FailureReason::PROVIDER_FAILURE,
        static fn (): PublicAddressResult => $svcAdmitForgedDef->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH),
    );

    // 2) INTERNAL_STAGE remaps unexpected MALFORMED_INPUT -> PROVIDER_FAILURE while preserving ENVIRONMENT_FAILURE.
    foreach ([
        'hmac' => makeDoubleProviders(hmac: new DoubleHmacSha512(throwPrimitives: FailureReason::MALFORMED_INPUT)),
        'ecc_addScalar' => makeDoubleProviders(ecc: new DoubleSecp256k1(throwOnAddScalar: FailureReason::MALFORMED_INPUT)),
        'sha256' => makeDoubleProviders(sha: new DoubleSha256(throwPrimitives: FailureReason::MALFORMED_INPUT)),
        'ripemd160' => makeDoubleProviders(ripe: new DoubleRipemd160(throwPrimitives: FailureReason::MALFORMED_INPUT)),
        'b58_encode' => makeDoubleProviders(b58: new DoubleBase58Check(throwOnEncode: FailureReason::MALFORMED_INPUT)),
    ] as $stageName => $stageProviders) {
        $svcInternalMalformed = DerivePublicAddress::withProviders($stageProviders);
        $assertRejects(
            'suite2_o06_precedence',
            "G11 CoreProviderBridge INTERNAL_STAGE ({$stageName}) remaps unexpected MALFORMED_INPUT -> PROVIDER_FAILURE",
            FailureReason::PROVIDER_FAILURE,
            static fn (): PublicAddressResult => $svcInternalMalformed->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH),
        );
    }

    // 3) Raw vendor \RuntimeException -> PROVIDER_FAILURE with previous === null, code === 0, message === reason->value, 0 vendor message leak.
    $svcVendorFault = DerivePublicAddress::withProviders(
        makeDoubleProviders(hmac: new DoubleHmacSha512(throwVendor: true)),
    );
    $vendorEx = $assertRejects(
        'suite2_o06_precedence',
        'Policy P3 vendor RuntimeException -> fresh PROVIDER_FAILURE',
        FailureReason::PROVIDER_FAILURE,
        static fn (): PublicAddressResult => $svcVendorFault->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertCheck(
        'suite2_o06_precedence',
        'Policy P3 fresh rethrow strips vendor exception message and previous chain',
        $vendorEx->getPrevious() === null
            && $vendorEx->getCode() === 0
            && $vendorEx->getMessage() === FailureReason::PROVIDER_FAILURE->value
            && assertZeroCanaryLeak($vendorEx, ['SECRET_VENDOR_HMAC_FAULT']),
    );

    // 4) PrimitivesException forces $setupDiagnostic === null outside INVALID_DEFINITION.
    $nonDefEx = new PrimitivesException(FailureReason::MALFORMED_INPUT, SetupDiagnostic::create(code: 'must-be-dropped'));
    $defEx = new PrimitivesException(FailureReason::INVALID_DEFINITION, SetupDiagnostic::create(code: 'kept-on-invalid-def'));
    $assertCheck(
        'suite2_o06_precedence',
        'PrimitivesException forces setupDiagnostic === null outside INVALID_DEFINITION',
        $nonDefEx->setupDiagnostic === null && $defEx->setupDiagnostic?->code === 'kept-on-invalid-def',
    );

    // 5) Candidate A SetupDiagnostic fields ('id' on duplicate-flow, 'at' on missing-occurrence-binding) survive conversion intact!
    $fromPackFn = \Closure::bind(
        static fn (ProtocolPack $pack, BitcoinProviders $providers): DerivePublicAddress => DerivePublicAddress::fromPack($pack, $providers),
        null,
        DerivePublicAddress::class,
    );
    $m06BasePack = BitcoinPackBuilder::buildBitcoinM06P2pkhPack();
    $dupFlowPack = new ProtocolPack(
        $m06BasePack->protocolId,
        $m06BasePack->revisionId,
        $m06BasePack->maxSecurityTier,
        $m06BasePack->networkSchema,
        $m06BasePack->networks,
        $m06BasePack->capabilities,
        $m06BasePack->contracts,
        $m06BasePack->projections,
        [$m06BasePack->flows[0], $m06BasePack->flows[0]],
        $m06BasePack->routeSpecs,
        $m06BasePack->requiredProviderContracts,
        $m06BasePack->preludeLabel,
    );
    $dupFlowEx = $assertRejects(
        'suite2_o06_precedence',
        'Candidate A duplicate-flow -> INVALID_DEFINITION preserving field=id',
        FailureReason::INVALID_DEFINITION,
        static fn (): DerivePublicAddress => $fromPackFn($dupFlowPack, makeDoubleProviders()),
    );
    $assertCheck(
        'suite2_o06_precedence',
        'Candidate A duplicate-flow SetupDiagnostic preserves code=duplicate-flow & field=id',
        $dupFlowEx->setupDiagnostic?->code === 'duplicate-flow' && $dupFlowEx->setupDiagnostic?->field === 'id',
    );

    $missingBindingPack = new ProtocolPack(
        $m06BasePack->protocolId,
        $m06BasePack->revisionId,
        $m06BasePack->maxSecurityTier,
        $m06BasePack->networkSchema,
        $m06BasePack->networks,
        $m06BasePack->capabilities,
        $m06BasePack->contracts,
        $m06BasePack->projections,
        $m06BasePack->flows,
        [new RouteSpec('mainnet', AddressPolicy::P2PKH, 'public-address', 'public-address', [])],
        $m06BasePack->requiredProviderContracts,
        $m06BasePack->preludeLabel,
    );
    $missingBindingEx = $assertRejects(
        'suite2_o06_precedence',
        'Candidate A missing-occurrence-binding -> INVALID_DEFINITION preserving field=at',
        FailureReason::INVALID_DEFINITION,
        static fn (): DerivePublicAddress => $fromPackFn($missingBindingPack, makeDoubleProviders()),
    );
    $assertCheck(
        'suite2_o06_precedence',
        'Candidate A missing-occurrence-binding SetupDiagnostic preserves code=missing-occurrence-binding, field=at & occurrencePath=[encode]',
        $missingBindingEx->setupDiagnostic?->code === 'missing-occurrence-binding'
            && $missingBindingEx->setupDiagnostic?->field === 'at'
            && $missingBindingEx->setupDiagnostic?->occurrencePath === ['encode'],
    );

    // 6) Base58Check::encode adversarial output shapes on M06 -> PROVIDER_FAILURE (never SUCCESS / INTERNAL_FAILURE).
    $adversarialEncodeOutputs = [
        'empty' => '',
        'ambiguous-chars' => '0OIl',
        'single-x' => 'x',
        'single-A' => 'A',
        'repeat-A-160' => str_repeat('A', 160),
        'nul-byte' => "1abc\0def",
        'whitespace' => '1abc def',
        'non-ascii' => "\xff",
        'uppercase-bech32' => 'BC1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9',
        'b58-too-short-24' => str_repeat('1', 24),
        'b58-too-long-36' => str_repeat('1', 36),
    ];
    foreach ($adversarialEncodeOutputs as $outKind => $badOut) {
        $svcBadB58Out = DerivePublicAddress::withProviders(
            makeDoubleProviders(b58: new DoubleBase58Check(forcedEncodeOutput: $badOut)),
        );
        $assertRejects(
            'suite2_o06_precedence',
            "M06 Base58Check::encode adversarial output ({$outKind}) -> PROVIDER_FAILURE",
            FailureReason::PROVIDER_FAILURE,
            static fn (): PublicAddressResult => $svcBadB58Out->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH),
        );
    }

    // -------------------------------------------------------------------------
    // SUITE 3: BitcoinProviders Wiring Rules (D6 / 2A)
    // -------------------------------------------------------------------------

    $baseProviders = makeDoubleProviders();
    $assertCheck('suite3_provider_wiring', 'explicit() leaves segwitV0KeyHashEncoder() === null', $baseProviders->segwitV0KeyHashEncoder() === null);

    $withSegwit = $baseProviders->withSegwitV0KeyHashEncoder(new DoubleSegwitV0Encoder());
    $assertCheck(
        'suite3_provider_wiring',
        'withSegwitV0KeyHashEncoder() is immutable',
        $baseProviders->segwitV0KeyHashEncoder() === null && $withSegwit->segwitV0KeyHashEncoder() instanceof SegwitV0KeyHashEncoder,
    );

    // M06 rejects non-null SegwitV0KeyHashEncoder with INVALID_DEFINITION.
    $assertRejects(
        'suite3_provider_wiring',
        'M06 profile rejects non-null SegwitV0KeyHashEncoder -> INVALID_DEFINITION',
        FailureReason::INVALID_DEFINITION,
        static fn (): DerivePublicAddress => DerivePublicAddress::withProviders($withSegwit),
    );

    // M07 rejects null SegwitV0KeyHashEncoder with INVALID_DEFINITION, and succeeds when non-null.
    $assertRejects(
        'suite3_provider_wiring',
        'M07 profile rejects null SegwitV0KeyHashEncoder -> INVALID_DEFINITION',
        FailureReason::INVALID_DEFINITION,
        static fn (): DerivePublicAddress => $buildM07($baseProviders),
    );

    // M07 derives all 6 routes (mainnet/testnet x p2pkh/p2sh-p2wpkh/p2wpkh).
    $m07RouteVersions = [
        'mainnet' => [
            AddressPolicy::P2PKH => '0488b21e',
            AddressPolicy::P2SH_P2WPKH => '049d7cb2',
            AddressPolicy::P2WPKH => '04b24746',
        ],
        'testnet' => [
            AddressPolicy::P2PKH => '043587cf',
            AddressPolicy::P2SH_P2WPKH => '044a5262',
            AddressPolicy::P2WPKH => '045f1cf6',
        ],
    ];
    foreach ($m07RouteVersions as $netId => $policyMap) {
        $netObj = $shippedNetworks->get($netId);
        foreach ($policyMap as $pol => $verHex) {
            $res = $m07DoubleService->derive(makeBip32Envelope(versionHex: $verHex), [0, 1], $netObj, $pol);
            $assertCheck(
                'suite3_provider_wiring',
                "M07 executes {$netId}/{$pol}",
                $res->networkId === $netId && $res->policy === $pol && $res->relativePath === [0, 1],
            );
        }
    }

    // M07 Base58Check::encode (P2PKH / P2SH-P2WPKH) & SegwitV0KeyHashEncoder::encode (P2WPKH) adversarial output checks -> PROVIDER_FAILURE.
    foreach ($adversarialEncodeOutputs as $outKind => $badOut) {
        $svcM07BadB58 = $buildM07(makeDoubleProviders(
            b58: new DoubleBase58Check(forcedEncodeOutput: $badOut),
            segwit: new DoubleSegwitV0Encoder(),
        ));
        $assertRejects(
            'suite3_provider_wiring',
            "M07 P2PKH Base58Check::encode adversarial output ({$outKind}) -> PROVIDER_FAILURE",
            FailureReason::PROVIDER_FAILURE,
            static fn (): PublicAddressResult => $svcM07BadB58->derive(makeBip32Envelope(versionHex: '0488b21e'), [0], $mainnet, AddressPolicy::P2PKH),
        );
        $assertRejects(
            'suite3_provider_wiring',
            "M07 P2SH-P2WPKH Base58Check::encode adversarial output ({$outKind}) -> PROVIDER_FAILURE",
            FailureReason::PROVIDER_FAILURE,
            static fn (): PublicAddressResult => $svcM07BadB58->derive(makeBip32Envelope(versionHex: '049d7cb2'), [0], $mainnet, AddressPolicy::P2SH_P2WPKH),
        );
    }
    foreach ($adversarialEncodeOutputs + [
        'wrong-hrp' => 'tb1qqpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9',
        'wrong-witness-ver' => 'bc1pqpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9',
        'invalid-bech32-char' => 'bc1q' . str_repeat('b', 38),
        'bech32-wrong-len' => 'bc1q' . str_repeat('q', 37),
    ] as $outKind => $badOut) {
        $svcM07BadSegwit = $buildM07(makeDoubleProviders(
            segwit: new DoubleSegwitV0Encoder(forcedEncodeOutput: $badOut),
        ));
        $assertRejects(
            'suite3_provider_wiring',
            "M07 P2WPKH SegwitV0KeyHashEncoder::encode adversarial output ({$outKind}) -> PROVIDER_FAILURE",
            FailureReason::PROVIDER_FAILURE,
            static fn (): PublicAddressResult => $svcM07BadSegwit->derive(makeBip32Envelope(versionHex: '04b24746'), [0], $mainnet, AddressPolicy::P2WPKH),
        );
    }

    // 1-line withSecp256k1() swap + immutability of all 6 withers.
    $altSha = new DoubleSha256(label: 'alt-sha256');
    $altRipe = new DoubleRipemd160(label: 'alt-ripemd160');
    $altHmac = new DoubleHmacSha512(label: 'alt-hmac512');
    $altEcc = new DoubleSecp256k1(label: 'alt-secp256k1');
    $altB58 = new DoubleBase58Check(label: 'alt-b58');
    $swappedAll = $baseProviders
        ->withSha256($altSha)
        ->withRipemd160($altRipe)
        ->withHmacSha512($altHmac)
        ->withSecp256k1($altEcc)
        ->withBase58Check($altB58);
    $assertCheck(
        'suite3_provider_wiring',
        'All 5 base with* methods preserve immutability and return updated instances',
        $baseProviders->secp256k1() !== $altEcc
            && $swappedAll->sha256() === $altSha
            && $swappedAll->ripemd160() === $altRipe
            && $swappedAll->hmacSha512() === $altHmac
            && $swappedAll->secp256k1() === $altEcc
            && $swappedAll->base58Check() === $altB58,
    );

    $svcSwappedEcc = DerivePublicAddress::withProviders($baseProviders->withSecp256k1($altEcc));
    $resSwapped = $svcSwappedEcc->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH);
    $assertCheck(
        'suite3_provider_wiring',
        '1-line withSecp256k1() swap routes derivation and updates inspection binding',
        $altEcc->admitCalls === 1
            && $altEcc->addScalarCalls === 1
            && $resSwapped->relativePath === [0]
            && $svcSwappedEcc->inspect()->providerBindings['secp256k1-point-ops'] === 'alt-secp256k1',
    );

    $dynamicWithProviders = [DerivePublicAddress::class, 'withProviders'];
    $caughtWithProvidersTypeError = false;
    try {
        /** @var callable $dynamicWithProviders */
        $dynamicWithProviders(new \stdClass());
    } catch (\TypeError) {
        $caughtWithProvidersTypeError = true;
    }
    $assertCheck('suite3_provider_wiring', 'withProviders($nonProviders) throws native TypeError', $caughtWithProvidersTypeError);

    // -------------------------------------------------------------------------
    // SUITE 4: NetworkDefinition & NetworkDefinitions (D3 / 4A)
    // -------------------------------------------------------------------------

    $reorderedMainnet = NetworkDefinition::fromEntries([
        ['publicVersions', [
            ['04b24746', AddressPolicy::P2WPKH],
            ['0488b21e', AddressPolicy::P2PKH],
            ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
        ]],
        ['segwitHrp', 'bc'],
        ['p2shVersion', '05'],
        ['identifier', 'mainnet'],
        ['p2pkhVersion', '00'],
    ]);
    $assertCheck(
        'suite4_networks',
        'Reordered pair-list equals shipped mainnet & sorts publicVersionsHex lexicographically',
        $mainnet->semanticallyEquals($reorderedMainnet)
            && $reorderedMainnet->publicVersionsHex() === [
                ['0488b21e', 'p2pkh'],
                ['049d7cb2', 'p2sh-p2wpkh'],
                ['04b24746', 'p2wpkh'],
            ]
            && $shippedNetworks->resolveEquivalent($reorderedMainnet) === $mainnet,
    );

    // All-decimal 8-char hex version ('12345678') does not suffer PHP int-key coercion.
    $decimalHexNet = NetworkDefinition::fromEntries([
        ['identifier', 'decimal-net'],
        ['p2pkhVersion', '00'],
        ['p2shVersion', '05'],
        ['segwitHrp', 'dn'],
        ['publicVersions', [
            ['99999999', AddressPolicy::P2WPKH],
            ['12345678', AddressPolicy::P2PKH],
            ['12345679', AddressPolicy::P2SH_P2WPKH],
        ]],
    ]);
    $assertCheck(
        'suite4_networks',
        'All-decimal 4B hex versions avoid PHP int-key coercion and sort as strings',
        $decimalHexNet->publicVersionsHex()[0] === ['12345678', 'p2pkh']
            && $decimalHexNet->policyForPublicVersionBytes("\x12\x34\x56\x78") === 'p2pkh',
    );

    // Detached copy check on publicVersionsHex() and caller &-reference resistance.
    $mutId = 'custom-net';
    $mutVer = '0488b21e';
    $aliasedEntries = [
        ['identifier', &$mutId],
        ['p2pkhVersion', '00'],
        ['p2shVersion', '05'],
        ['segwitHrp', 'cn'],
        ['publicVersions', [
            [&$mutVer, AddressPolicy::P2PKH],
            ['049d7cb2', AddressPolicy::P2SH_P2WPKH],
            ['04b24746', AddressPolicy::P2WPKH],
        ]],
    ];
    $aliasedNet = NetworkDefinition::fromEntries($aliasedEntries);
    $mutId = 'mutated-net';
    $mutVer = 'ffffffff';
    $versionsCopy = $aliasedNet->publicVersionsHex();
    $versionsCopy[0][0] = '00000000';
    $assertCheck(
        'suite4_networks',
        'NetworkDefinition detaches caller &-references and returns detached publicVersionsHex() copy',
        $aliasedNet->identifier === 'custom-net' && $aliasedNet->publicVersionsHex()[0][0] === '0488b21e',
    );

    // Invalid NetworkDefinition::fromEntries cases -> INVALID_DEFINITION.
    foreach ([
        'non-array' => 'mainnet',
        'empty-list' => [],
        'assoc-map' => ['identifier' => 'mainnet'],
        'missing-field' => [
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
        ],
        'duplicate-field' => [
            ['identifier', 'mainnet'],
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [['0488b21e', 'p2pkh'], ['049d7cb2', 'p2sh-p2wpkh'], ['04b24746', 'p2wpkh']]],
        ],
        'unknown-field' => [
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [['0488b21e', 'p2pkh'], ['049d7cb2', 'p2sh-p2wpkh'], ['04b24746', 'p2wpkh']]],
            ['extraField', '00'],
        ],
        'uppercase-hex' => [
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '0A'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [['0488b21e', 'p2pkh'], ['049d7cb2', 'p2sh-p2wpkh'], ['04b24746', 'p2wpkh']]],
        ],
        'uppercase-hrp' => [
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'BC'],
            ['publicVersions', [['0488b21e', 'p2pkh'], ['049d7cb2', 'p2sh-p2wpkh'], ['04b24746', 'p2wpkh']]],
        ],
        'duplicate-version-hex' => [
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [['12345678', 'p2pkh'], ['12345678', 'p2sh-p2wpkh'], ['04b24746', 'p2wpkh']]],
        ],
        'duplicate-policy' => [
            ['identifier', 'mainnet'],
            ['p2pkhVersion', '00'],
            ['p2shVersion', '05'],
            ['segwitHrp', 'bc'],
            ['publicVersions', [['0488b21e', 'p2pkh'], ['049d7cb2', 'p2pkh'], ['04b24746', 'p2wpkh']]],
        ],
    ] as $badNetCase => $badEntries) {
        $ex = $assertRejects(
            'suite4_networks',
            "NetworkDefinition::fromEntries rejects {$badNetCase}",
            FailureReason::INVALID_DEFINITION,
            static fn (): NetworkDefinition => NetworkDefinition::fromEntries($badEntries),
        );
        $assertCheck('suite4_networks', "fromEntries {$badNetCase} populates SetupDiagnostic", $ex->setupDiagnostic instanceof SetupDiagnostic);
    }

    // Version getters: 1B raw, 4B lookup null vs MALFORMED_INPUT.
    $assertCheck(
        'suite4_networks',
        'p2pkhVersionBytes & p2shVersionBytes return exact 1-byte strings',
        $mainnet->p2pkhVersionBytes() === "\x00"
            && $mainnet->p2shVersionBytes() === "\x05"
            && $testnet->p2pkhVersionBytes() === "\x6f"
            && $testnet->p2shVersionBytes() === "\xc4",
    );
    $assertCheck(
        'suite4_networks',
        'publicVersionBytesForPolicy & policyForPublicVersionBytes return mapped value or null on unmapped well-typed input',
        $mainnet->publicVersionBytesForPolicy(AddressPolicy::P2PKH) === "\x04\x88\xb2\x1e"
            && $mainnet->publicVersionBytesForPolicy('p2tr') === null
            && $mainnet->policyForPublicVersionBytes("\x04\x88\xb2\x1e") === AddressPolicy::P2PKH
            && $mainnet->policyForPublicVersionBytes("\xde\xad\xbe\xef") === null,
    );
    $assertRejects('suite4_networks', 'publicVersionBytesForPolicy("") -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): ?string => $mainnet->publicVersionBytesForPolicy(''));
    $assertRejects('suite4_networks', 'publicVersionBytesForPolicy(123) -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): ?string => $mainnet->publicVersionBytesForPolicy(123));
    $assertRejects('suite4_networks', 'policyForPublicVersionBytes(3B) -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): ?string => $mainnet->policyForPublicVersionBytes("\x01\x02\x03"));
    $assertRejects('suite4_networks', 'policyForPublicVersionBytes(123) -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): ?string => $mainnet->policyForPublicVersionBytes(123));

    // NetworkDefinitions::shipped() catalog lookups.
    $ids = $shippedNetworks->identifiers();
    $ids[0] = 'mutated';
    $assertCheck('suite4_networks', 'NetworkDefinitions::identifiers() returns detached [mainnet, testnet]', $shippedNetworks->identifiers() === ['mainnet', 'testnet']);
    $assertRejects('suite4_networks', 'NetworkDefinitions::get("") -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): NetworkDefinition => $shippedNetworks->get(''));
    $assertRejects('suite4_networks', 'NetworkDefinitions::get(null) -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): NetworkDefinition => $shippedNetworks->get(null));
    $assertRejects('suite4_networks', 'NetworkDefinitions::get("signet") -> UNSUPPORTED_INTENT', FailureReason::UNSUPPORTED_INTENT, static fn (): NetworkDefinition => $shippedNetworks->get('signet'));
    $assertRejects('suite4_networks', 'NetworkDefinitions::resolveEquivalent("mainnet") -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): NetworkDefinition => $shippedNetworks->resolveEquivalent('mainnet'));
    $assertRejects('suite4_networks', 'NetworkDefinitions::resolveEquivalent($signet) -> UNSUPPORTED_INTENT', FailureReason::UNSUPPORTED_INTENT, static fn (): NetworkDefinition => $shippedNetworks->resolveEquivalent($signet));
    $assertRejects('suite4_networks', 'NetworkDefinitions::resolveEquivalent($conflictingMainnet) -> INVALID_DEFINITION', FailureReason::INVALID_DEFINITION, static fn (): NetworkDefinition => $shippedNetworks->resolveEquivalent($conflictingMainnet));

    // -------------------------------------------------------------------------
    // SUITE 5: Inspection\ Pure 2A DTOs & Pinned Digests (D5 / 3A+(b), G4, G12)
    // -------------------------------------------------------------------------

    $m06View = $m06DoubleService->inspect();
    $m07View = $m07DoubleService->inspect();
    $assertCheck(
        'suite5_inspection',
        'M06 inspect() matches exact pinned digest b1f62f4f... & 2 routes',
        $m06View->protocolId === 'bitcoin'
            && $m06View->revisionId === 'bitcoin-m06-p2pkh-v1'
            && $m06View->maxSecurityTier === 'PUBLIC_ONLY'
            && $m06View->catalogueDigest === BitcoinPackBuilder::M06_DIGEST
            && $m06View->preludeCapability === 'raw-public-request-admission'
            && $m06View->supportedRoutes === ['mainnet/p2pkh', 'testnet/p2pkh']
            && count($m06View->providerBindings) === 5
            && $m06View->routes['mainnet/p2pkh']->stepCount === 7
            && $m06View->routes['mainnet/p2pkh']->steps[0]->index === 0
            && $m06View->routes['mainnet/p2pkh']->steps[6]->index === 6,
    );
    $assertCheck(
        'suite5_inspection',
        'M07 inspect() matches exact pinned digest f36cb33f... & 6 routes',
        $m07View->protocolId === 'bitcoin'
            && $m07View->revisionId === 'bitcoin-m07-v1'
            && $m07View->maxSecurityTier === 'PUBLIC_ONLY'
            && $m07View->catalogueDigest === BitcoinPackBuilder::M07_DIGEST
            && $m07View->supportedRoutes === [
                'mainnet/p2pkh',
                'mainnet/p2sh-p2wpkh',
                'mainnet/p2wpkh',
                'testnet/p2pkh',
                'testnet/p2sh-p2wpkh',
                'testnet/p2wpkh',
            ]
            && count($m07View->providerBindings) === 6
            && $m07View->routes['mainnet/p2sh-p2wpkh']->stepCount === 10
            && $m07View->routes['mainnet/p2wpkh']->stepCount === 6,
    );

    // inspectRoute(NetworkDefinition, mixed) matches stages 1, 3, and 4b identically to derive().
    $routeViewMainP2pkh = $m06DoubleService->inspectRoute($mainnet, AddressPolicy::P2PKH);
    $assertCheck('suite5_inspection', 'inspectRoute(mainnet, p2pkh) matches inspect()', $routeViewMainP2pkh->routeKey === 'mainnet/p2pkh' && $routeViewMainP2pkh->stepCount === 7);

    $dynamicInspectRoute = [$m06DoubleService, 'inspectRoute'];
    $caughtInspectTypeError = false;
    try {
        /** @var callable $dynamicInspectRoute */
        $dynamicInspectRoute('mainnet', AddressPolicy::P2PKH);
    } catch (\TypeError) {
        $caughtInspectTypeError = true;
    }
    $assertCheck('suite5_inspection', 'inspectRoute Stage 1 non-NetworkDefinition -> TypeError', $caughtInspectTypeError);
    $assertRejects('suite5_inspection', 'inspectRoute Stage 1 signet -> UNSUPPORTED_INTENT', FailureReason::UNSUPPORTED_INTENT, static fn (): RouteInspectionView => $m06DoubleService->inspectRoute($signet, AddressPolicy::P2PKH));
    $assertRejects('suite5_inspection', 'inspectRoute Stage 1 conflicting mainnet -> INVALID_DEFINITION', FailureReason::INVALID_DEFINITION, static fn (): RouteInspectionView => $m06DoubleService->inspectRoute($conflictingMainnet, AddressPolicy::P2PKH));
    $assertRejects('suite5_inspection', 'inspectRoute Stage 3 non-string policy -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): RouteInspectionView => $m06DoubleService->inspectRoute($mainnet, 123));
    $assertRejects('suite5_inspection', 'inspectRoute Stage 3 unknown foo policy -> UNSUPPORTED_INTENT', FailureReason::UNSUPPORTED_INTENT, static fn (): RouteInspectionView => $m06DoubleService->inspectRoute($mainnet, 'foo'));
    $assertRejects('suite5_inspection', 'inspectRoute Stage 4b inactive P2WPKH on M06 -> UNSUPPORTED_INTENT', FailureReason::UNSUPPORTED_INTENT, static fn (): RouteInspectionView => $m06DoubleService->inspectRoute($mainnet, AddressPolicy::P2WPKH));

    // Detached &-alias mutation check on StepInspectionView constructor + PublicAddressResult constructor guard.
    $aliasedPort = 'input';
    $aliasedDesc = ['kind' => &$aliasedPort, 'port' => 'bytes'];
    $aliasedInputs = ['bytes' => &$aliasedDesc];
    $customStep = new StepInspectionView(
        0,
        ['sha'],
        'sha256',
        'delegated',
        'PUBLIC_ONLY',
        ['sha256'],
        ['sha256' => 'double'],
        $aliasedInputs,
        [],
        ['digest'],
    );
    $aliasedPort = 'corrupted';
    $assertCheck('suite5_inspection', 'StepInspectionView deep-detaches &-aliased input maps', $customStep->inputs['bytes']['kind'] === 'input');
    $assertRejects(
        'suite5_inspection',
        'StepInspectionView rejects VIEW_ONLY securityTier -> INTERNAL_FAILURE',
        FailureReason::INTERNAL_FAILURE,
        static fn (): StepInspectionView => new StepInspectionView(0, ['sha'], 'sha256', 'delegated', 'VIEW_ONLY', [], [], [], [], ['digest']),
    );
    foreach ([
        'empty-address' => static fn (): PublicAddressResult => new PublicAddressResult('', 'mainnet', 'p2pkh', [0]),
        'empty-network' => static fn (): PublicAddressResult => new PublicAddressResult('13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw', '', 'p2pkh', [0]),
        'invalid-policy' => static fn (): PublicAddressResult => new PublicAddressResult('13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw', 'mainnet', 'foo', [0]),
        'empty-path' => static fn (): PublicAddressResult => new PublicAddressResult('13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw', 'mainnet', 'p2pkh', []),
        'assoc-path' => static fn (): PublicAddressResult => new PublicAddressResult('13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw', 'mainnet', 'p2pkh', ['idx' => 0]),
        'negative-coord' => static fn (): PublicAddressResult => new PublicAddressResult('13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw', 'mainnet', 'p2pkh', [-1]),
        'hardened-coord' => static fn (): PublicAddressResult => new PublicAddressResult('13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw', 'mainnet', 'p2pkh', [2147483648]),
        'over-255-coords' => static fn (): PublicAddressResult => new PublicAddressResult('13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw', 'mainnet', 'p2pkh', array_fill(0, 256, 0)),
    ] as $badResCase => $badResFn) {
        $assertRejects(
            'suite5_inspection',
            "PublicAddressResult rejects {$badResCase} -> INTERNAL_FAILURE",
            FailureReason::INTERNAL_FAILURE,
            $badResFn,
        );
    }
    $aliasedCoord = 0;
    $aliasedRelPath = [&$aliasedCoord, 1];
    $detachedResult = new PublicAddressResult('13Q3u97PKtyERBpXg31MLoJbQsECgJiMMw', 'mainnet', 'p2pkh', $aliasedRelPath);
    $derivedDetachedResult = $m06DoubleService->derive(makeBip32Envelope(), $aliasedRelPath, $mainnet, AddressPolicy::P2PKH);
    $aliasedCoord = 999;
    $assertCheck(
        'suite5_inspection',
        'PublicAddressResult and derive() deep-detach &-aliased relativePath',
        $detachedResult->relativePath === [0, 1] && $derivedDetachedResult->relativePath === [0, 1],
    );
    $assertRejects(
        'suite5_inspection',
        'PointAdditionOutcome::compressedPublicKey() on infinity -> INTERNAL_FAILURE (3.2A / G8)',
        FailureReason::INTERNAL_FAILURE,
        static fn (): string => PointAdditionOutcome::infinity()->compressedPublicKey(),
    );
    $assertRejects(
        'suite5_inspection',
        'PointAdditionOutcome::finite() on invalid bytes -> PROVIDER_FAILURE (G8)',
        FailureReason::PROVIDER_FAILURE,
        static fn (): PointAdditionOutcome => PointAdditionOutcome::finite('invalid'),
    );

    // -------------------------------------------------------------------------
    // SUITE 6: 3.3A Behavioral Serialization Guard (G3 — All 11 Public Classes)
    // -------------------------------------------------------------------------

    $sampleResult = $m06DoubleService->derive(makeBip32Envelope(), [0], $mainnet, AddressPolicy::P2PKH);
    $serializableTargets = [
        'PrimitivesException' => new PrimitivesException(FailureReason::MALFORMED_INPUT),
        'SetupDiagnostic' => SetupDiagnostic::create(),
        'NetworkDefinition' => $mainnet,
        'NetworkDefinitions' => $shippedNetworks,
        'PublicAddressResult' => $sampleResult,
        'DerivePublicAddress' => $m06DoubleService,
        'AssemblyInspectionView' => $m06View,
        'RouteInspectionView' => $routeViewMainP2pkh,
        'StepInspectionView' => $routeViewMainP2pkh->steps[0],
        'PointAdditionOutcome' => PointAdditionOutcome::infinity(),
        'BitcoinProviders' => $baseProviders,
    ];
    foreach ($serializableTargets as $shortName => $instance) {
        $fqcn = $instance::class;
        $blockedSerialize = false;
        try {
            serialize($instance);
        } catch (\BadMethodCallException) {
            $blockedSerialize = true;
        }
        $blockedUnserializeO = false;
        $payloadO = 'O:' . strlen($fqcn) . ':"' . $fqcn . '":0:{}';
        try {
            unserialize($payloadO);
        } catch (\BadMethodCallException) {
            $blockedUnserializeO = true;
        }
        $blockedUnserializeC = false;
        $payloadC = 'C:' . strlen($fqcn) . ':"' . $fqcn . '":0:{}';
        try {
            unserialize($payloadC);
        } catch (\BadMethodCallException) {
            $blockedUnserializeC = true;
        }
        $assertCheck('suite6_serialization', "{$shortName} serialize() throws BadMethodCallException", $blockedSerialize);
        $assertCheck('suite6_serialization', "{$shortName} unserialize(O:) throws BadMethodCallException", $blockedUnserializeO);
        $assertCheck('suite6_serialization', "{$shortName} unserialize(C:) throws BadMethodCallException", $blockedUnserializeC);
    }

    // -------------------------------------------------------------------------
    // SUITE 7: Weak-Caller Coercion Lab (freeze-lab/weak-caller-freeze.php, strict_types=0)
    // -------------------------------------------------------------------------

    /** @var array<string, \Closure> $weak */
    $weak = require __DIR__ . '/freeze-lab/weak-caller-freeze.php';
    $assertCheck(
        'suite7_weak_caller',
        'weak-caller-freeze.php runs under genuine declare(strict_types=0)',
        $weak['proveWeakInt']('2') === 2
            && $weak['proveWeakString'](123) === '123'
            && $weak['proveWeakBool'](1) === true,
    );

    $stringableKey = new class {
        public function __toString(): string
        {
            return REAL_TV1_XPUB;
        }
    };
    $stringablePolicy = new class {
        public function __toString(): string
        {
            return AddressPolicy::P2PKH;
        }
    };
    $stringable33B = new class {
        public function __toString(): string
        {
            return "\x02" . str_repeat("\x11", 32);
        }
    };

    // Weak-caller derive(): int/bool/float/Stringable for key, path, and policy -> PrimitivesException (never coerced!).
    foreach (['int' => 12345, 'bool' => true, 'float' => 1.25, 'Stringable' => $stringableKey] as $kind => $badVal) {
        $assertRejects(
            'suite7_weak_caller',
            "weak derive() key={$kind} -> MALFORMED_INPUT",
            FailureReason::MALFORMED_INPUT,
            static fn (): PublicAddressResult => $weak['derive']($m06DoubleService, $badVal, [0], $mainnet, AddressPolicy::P2PKH),
        );
        $assertRejects(
            'suite7_weak_caller',
            "weak derive() path={$kind} -> MALFORMED_INPUT",
            FailureReason::MALFORMED_INPUT,
            static fn (): PublicAddressResult => $weak['derive']($m06DoubleService, makeBip32Envelope(), $badVal, $mainnet, AddressPolicy::P2PKH),
        );
        $assertRejects(
            'suite7_weak_caller',
            "weak derive() policy={$kind} -> MALFORMED_INPUT",
            FailureReason::MALFORMED_INPUT,
            static fn (): PublicAddressResult => $weak['derive']($m06DoubleService, makeBip32Envelope(), [0], $mainnet, $badVal),
        );
    }
    foreach (['numeric-string' => ['0'], 'bool-elem' => [true], 'float-elem' => [0.0]] as $elemKind => $badPathList) {
        $assertRejects(
            'suite7_weak_caller',
            "weak derive() path element={$elemKind} -> PATH_BOUNDS",
            FailureReason::PATH_BOUNDS,
            static fn (): PublicAddressResult => $weak['derive']($m06DoubleService, makeBip32Envelope(), $badPathList, $mainnet, AddressPolicy::P2PKH),
        );
    }

    // Weak-caller derive() with string 'mainnet' for $network -> TypeError with 0 canary leakage!
    $weakKeyCanary = 'WEAK_CANARY_XPUB_SECRET_5544332211';
    $weakPathCanary = 'WEAK_CANARY_PATH_SECRET_99001122';
    $caughtWeakNetTypeError = false;
    try {
        $weak['derive']($m06DoubleService, $weakKeyCanary, [$weakPathCanary], 'mainnet', AddressPolicy::P2PKH);
    } catch (\TypeError $wte) {
        $caughtWeakNetTypeError = true;
        $assertCheck(
            'suite7_weak_caller',
            'weak derive(..., "mainnet", ...) throws TypeError with 0 canary leakage',
            assertZeroCanaryLeak($wte, ['WEAK_CANARY_XPUB_SECRET', 'WEAK_CANARY_PATH_SECRET']),
        );
    }
    $assertCheck('suite7_weak_caller', 'weak derive() string network TypeError thrown', $caughtWeakNetTypeError);

    // Weak-caller SetupDiagnostic::create(code: 123, entryIndex: "2") -> sanitized to 'invalid-definition' and null!
    $weakDiag = $weak['setupDiagnosticCreate'](123, 456, 789, '2', '3', true, 'occ', 101, 202);
    $assertCheck(
        'suite7_weak_caller',
        'weak SetupDiagnostic::create(code: 123, entryIndex: "2") sanitizes to invalid-definition & null (no weak coercion)',
        $weakDiag->code === 'invalid-definition'
            && $weakDiag->compositionId === null
            && $weakDiag->field === null
            && $weakDiag->entryIndex === null
            && $weakDiag->duplicateEntryIndex === null
            && $weakDiag->stepOrdinal === null
            && $weakDiag->occurrencePath === null
            && $weakDiag->bindingSetId === null
            && $weakDiag->rootCompositionId === null,
    );

    // Weak-caller NetworkDefinition::fromEntries(123), NetworkDefinitions::get(123), PointAdditionOutcome::finite(123), withProviders('bad').
    $assertRejects('suite7_weak_caller', 'weak NetworkDefinition::fromEntries(123) -> INVALID_DEFINITION', FailureReason::INVALID_DEFINITION, static fn (): NetworkDefinition => $weak['networkFromEntries'](123));
    $assertRejects('suite7_weak_caller', 'weak NetworkDefinitions::get(123) -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): NetworkDefinition => $weak['networksGet']($shippedNetworks, 123));
    $assertRejects('suite7_weak_caller', 'weak NetworkDefinitions::get(Stringable) -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): NetworkDefinition => $weak['networksGet']($shippedNetworks, $stringablePolicy));
    $assertRejects('suite7_weak_caller', 'weak NetworkDefinitions::resolveEquivalent("mainnet") -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): NetworkDefinition => $weak['networksResolveEquivalent']($shippedNetworks, 'mainnet'));
    $assertRejects('suite7_weak_caller', 'weak publicVersionBytesForPolicy(123) -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): ?string => $weak['publicVersionBytesForPolicy']($mainnet, 123));
    $assertRejects('suite7_weak_caller', 'weak policyForPublicVersionBytes(1234) -> MALFORMED_INPUT', FailureReason::MALFORMED_INPUT, static fn (): ?string => $weak['policyForPublicVersionBytes']($mainnet, 1234));
    $assertRejects('suite7_weak_caller', 'weak PointAdditionOutcome::finite(123) -> PROVIDER_FAILURE', FailureReason::PROVIDER_FAILURE, static fn (): PointAdditionOutcome => $weak['pointOutcomeFinite'](123));
    $assertRejects('suite7_weak_caller', 'weak PointAdditionOutcome::finite(Stringable) -> PROVIDER_FAILURE', FailureReason::PROVIDER_FAILURE, static fn (): PointAdditionOutcome => $weak['pointOutcomeFinite']($stringable33B));

    $caughtWeakWithProviders = false;
    try {
        $weak['withProviders']('bad');
    } catch (\TypeError) {
        $caughtWeakWithProviders = true;
    }
    $assertCheck('suite7_weak_caller', 'weak withProviders("bad") -> TypeError', $caughtWeakWithProviders);

    // -------------------------------------------------------------------------
    // SUITE 8: Cold Composition Setup Budget Gate (G18 — 200 Samples M06 & M07 < 128 KiB)
    // -------------------------------------------------------------------------

    $preBuiltM06Providers = makeDoubleProviders();
    $preBuiltM07Providers = makeDoubleProviders(segwit: new DoubleSegwitV0Encoder());
    $budgetStats = [];

    foreach ([
        'M06 (bitcoin-m06-p2pkh-v1)' => static fn (): DerivePublicAddress => DerivePublicAddress::withProviders($preBuiltM06Providers),
        'M07 (bitcoin-m07-v1)' => static fn (): DerivePublicAddress => $buildM07($preBuiltM07Providers),
    ] as $profileLabel => $factoryFn) {
        /** @var list<int> $peaks */
        $peaks = [];
        /** @var list<int> $retaineds */
        $retaineds = [];
        /** @var list<float> $latenciesUs */
        $latenciesUs = [];
        $crossings = 0;

        for ($i = 0; $i < 200; ++$i) {
            $assembled = null;
            unset($assembled);
            gc_collect_cycles();
            $memBefore = memory_get_usage(false);
            memory_reset_peak_usage();
            $t0 = hrtime(true);
            $assembled = $factoryFn();
            $t1 = hrtime(true);
            $peakDelta = max(0, memory_get_peak_usage(false) - $memBefore);
            $retDelta = max(0, memory_get_usage(false) - $memBefore);
            if ($peakDelta >= COLD_SETUP_BUDGET_BYTES) {
                ++$crossings;
            }
            $peaks[] = $peakDelta;
            $retaineds[] = $retDelta;
            $latenciesUs[] = ($t1 - $t0) / 1000.0;
            unset($assembled);
        }

        $maxPeak = max($peaks);
        $medPeak = (int) round(percentileValue($peaks, 0.50));
        $medRet = (int) round(percentileValue($retaineds, 0.50));
        $medUs = round(percentileValue($latenciesUs, 0.50), 2);
        $p95Us = round(percentileValue($latenciesUs, 0.95), 2);

        $budgetStats[$profileLabel] = [
            'samples' => 200,
            'median_peak_bytes' => $medPeak,
            'max_peak_bytes' => $maxPeak,
            'median_retained_bytes' => $medRet,
            'median_us' => $medUs,
            'p95_us' => $p95Us,
            'crossings_over_131072_bytes' => $crossings,
        ];

        $assertCheck(
            'suite8_cold_budget',
            "{$profileLabel} 200-sample cold setup < 131,072 B (0 crossings; max={$maxPeak} B)",
            $crossings === 0 && $maxPeak < COLD_SETUP_BUDGET_BYTES,
        );
    }

    // -------------------------------------------------------------------------
    // SUITE 9: Mandatory --real-vendor Mode (Simplito 1.0.13 + Tuupola 2.2.0 PhpEncoder)
    // -------------------------------------------------------------------------

    gc_collect_cycles();
    $autoloadMemBefore = memory_get_usage(false);
    memory_reset_peak_usage();
    require_once $realVendorAutoload;
    $autoloadRetainedBytes = max(0, memory_get_usage(false) - $autoloadMemBefore);
    $autoloadPeakBytes = max(0, memory_get_peak_usage(false) - $autoloadMemBefore);

    $assertCheck(
        'suite9_real_vendor',
        'Real vendor classes loaded (Elliptic\\EC, BN\\BN, Tuupola\\Base58\\PhpEncoder)',
        class_exists(\Elliptic\EC::class)
            && class_exists(\BN\BN::class)
            && class_exists(\Tuupola\Base58::class)
            && class_exists(\Tuupola\Base58\PhpEncoder::class),
    );

    // Measure separate informational cold first-use cost of new \Elliptic\EC('secp256k1') BEFORE any adapter caches Curves::$curves!
    gc_collect_cycles();
    $ecMemBefore = memory_get_usage(false);
    memory_reset_peak_usage();
    $ecT0 = hrtime(true);
    $coldEcInstance = new \Elliptic\EC('secp256k1');
    $ecT1 = hrtime(true);
    $ecColdPeakBytes = max(0, memory_get_peak_usage(false) - $ecMemBefore);
    $ecColdRetainedBytes = max(0, memory_get_usage(false) - $ecMemBefore);
    $ecColdWallUs = round(($ecT1 - $ecT0) / 1000.0, 2);
    unset($coldEcInstance);
    $assertCheck('suite9_real_vendor', 'First-use new Elliptic\\EC("secp256k1") cold metric captured', $ecColdPeakBytes > 0);

    // Build real default M06 service via DerivePublicAddress::default().
    $realService = DerivePublicAddress::default();
    $realView = $realService->inspect();
    $assertCheck(
        'suite9_real_vendor',
        'DerivePublicAddress::default() binds real Simplito, Tuupola & PHP runtime providers on M06',
        $realView->catalogueDigest === BitcoinPackBuilder::M06_DIGEST
            && $realView->providerBindings['secp256k1-point-ops'] === SimplitoSecp256k1Adapter::class
            && $realView->providerBindings['base58check'] === TuupolaBase58CheckAdapter::class
            && $realView->providerBindings['sha256'] === PhpRuntimeSha256::class
            && $realView->providerBindings['ripemd160'] === PhpRuntimeRipemd160::class
            && $realView->providerBindings['hmac-sha512'] === PhpRuntimeHmacSha512::class,
    );

    // Real Vector 1: Mainnet BIP32 TV1 m -> [0, 1] (p2pkh).
    $tv1Res = $realService->derive(REAL_TV1_XPUB, [0, 1], $mainnet, AddressPolicy::P2PKH);
    $assertCheck(
        'suite9_real_vendor',
        'Real BIP32 TV1 mainnet m -> [0, 1] P2PKH matches exact address, networkId, policy & relativePath=[0, 1]',
        $tv1Res->address === REAL_TV1_EXPECTED_ADDR
            && $tv1Res->networkId === 'mainnet'
            && $tv1Res->policy === AddressPolicy::P2PKH
            && $tv1Res->relativePath === [0, 1],
    );

    // Real Vector 2: Testnet BIP44 Hardened Ancestry (depth=3, fp=0xdeadbeef, child=0x80000000) -> [0, 0] (p2pkh, G16).
    $bip44Res = $realService->derive(REAL_BIP44_TPUB_HARDENED_ANCESTRY, [0, 0], $testnet, AddressPolicy::P2PKH);
    $assertCheck(
        'suite9_real_vendor',
        'Real BIP44 hardened ancestry tpub (child=0x80000000) -> [0, 0] P2PKH matches exact address, networkId, policy & relativePath=[0, 0] (G16)',
        $bip44Res->address === REAL_BIP44_TPUB_EXPECTED_ADDR
            && $bip44Res->networkId === 'testnet'
            && $bip44Res->policy === AddressPolicy::P2PKH
            && $bip44Res->relativePath === [0, 0],
    );

    // Real Vector 2b: Cross-network Stage 8 INCOMPATIBLE_INTENT with real tpub on mainnet & real xpub on testnet.
    $assertRejects(
        'suite9_real_vendor',
        'Real Stage 8 cross-network tpub on mainnet P2PKH -> INCOMPATIBLE_INTENT',
        FailureReason::INCOMPATIBLE_INTENT,
        static fn (): PublicAddressResult => $realService->derive(REAL_BIP44_TPUB_HARDENED_ANCESTRY, [0, 0], $mainnet, AddressPolicy::P2PKH),
    );
    $assertRejects(
        'suite9_real_vendor',
        'Real Stage 8 cross-network xpub on testnet P2PKH -> INCOMPATIBLE_INTENT',
        FailureReason::INCOMPATIBLE_INTENT,
        static fn (): PublicAddressResult => $realService->derive(REAL_TV1_XPUB, [0, 1], $testnet, AddressPolicy::P2PKH),
    );

    // Real Vector 3: Valid xpub envelope + off-curve point (02 + x=5) -> Exception('Invalid point') -> MALFORMED_INPUT via CoreProviderBridge (G11).
    $assertRejects(
        'suite9_real_vendor',
        'Real off-curve xpub -> Simplito Exception("Invalid point") -> MALFORMED_INPUT via CoreProviderBridge (G11)',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $realService->derive(REAL_OFF_CURVE_XPUB, [0], $mainnet, AddressPolicy::P2PKH),
    );

    // Real Vector 4: Unknown 4B version (0xdeadbeef) + off-curve point -> UNSUPPORTED_VERSION (Stage 6 before Stage 7).
    $assertRejects(
        'suite9_real_vendor',
        'Real unknown 4B version 0xdeadbeef + off-curve point -> UNSUPPORTED_VERSION (Stage 6 before Stage 7)',
        FailureReason::UNSUPPORTED_VERSION,
        static fn (): PublicAddressResult => $realService->derive(REAL_UNKNOWN_VER_OFF_CURVE, [0], $mainnet, AddressPolicy::P2PKH),
    );

    // Real Vector 5: All-'1' Base58Check bypass regression ('11111111', '1', '11111', 82×'1') -> MALFORMED_INPUT.
    $realB58 = new TuupolaBase58CheckAdapter();
    foreach (['1', '11111', REAL_ALL_ONES_BYPASS, str_repeat('1', 82)] as $onesVec) {
        $assertRejects(
            'suite9_real_vendor',
            "Real Tuupola PhpEncoder rejects all-'1' bypass vector len=" . strlen($onesVec),
            FailureReason::MALFORMED_INPUT,
            static fn (): string => $realB58->decode($onesVec),
        );
    }
    $assertRejects(
        'suite9_real_vendor',
        'Real derive() rejects all-"1" bypass vector "11111111" -> MALFORMED_INPUT',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $realService->derive(REAL_ALL_ONES_BYPASS, [0], $mainnet, AddressPolicy::P2PKH),
    );

    // Real Vector 6: Corrupted Base58Check checksum (last char '8' -> '7') -> MALFORMED_INPUT via M04 differential rule.
    $assertRejects(
        'suite9_real_vendor',
        'Real corrupted checksum xpub -> MALFORMED_INPUT via M04 differential re-encode rule',
        FailureReason::MALFORMED_INPUT,
        static fn (): PublicAddressResult => $realService->derive(REAL_TV1_BAD_CHECKSUM, [0, 1], $mainnet, AddressPolicy::P2PKH),
    );

    // Non-ASCII input on TuupolaBase58CheckAdapter::decode("é") -> Policy P3 fresh MALFORMED_INPUT without raw non-UTF-8 message echo.
    $nonAsciiEx = $assertRejects(
        'suite9_real_vendor',
        'Real TuupolaBase58CheckAdapter::decode("é") normalizes non-UTF-8 vendor InvalidArgumentException -> MALFORMED_INPUT',
        FailureReason::MALFORMED_INPUT,
        static fn (): string => $realB58->decode('é'),
    );
    $assertCheck('suite9_real_vendor', 'Normalized Base58 exception message is valid UTF-8 reason slug', preg_match('//u', $nonAsciiEx->getMessage()) === 1);

    // Real fault-injected Base58Check checked decoder & encoder -> PROVIDER_FAILURE (proves M04 differential rule distinguishes self-consistent fault!).
    $faultDecodeB58 = new TuupolaBase58CheckAdapter(
        checkedDecodeOverride: static function (): never {
            throw new \RuntimeException('SIMULATED_CHECKED_DECODER_FAULT');
        },
    );
    $svcFaultDecode = DerivePublicAddress::withProviders(BitcoinProviders::default()->withBase58Check($faultDecodeB58));
    $assertRejects(
        'suite9_real_vendor',
        'Real M04 differential rule classifies checked-decode fault on valid xpub as PROVIDER_FAILURE',
        FailureReason::PROVIDER_FAILURE,
        static fn (): PublicAddressResult => $svcFaultDecode->derive(REAL_TV1_XPUB, [0, 1], $mainnet, AddressPolicy::P2PKH),
    );

    $faultEncodeB58 = new TuupolaBase58CheckAdapter(
        encodeOverride: static function (): never {
            throw new \RuntimeException('SIMULATED_ENCODER_FAULT');
        },
    );
    $svcFaultEncode = DerivePublicAddress::withProviders(BitcoinProviders::default()->withBase58Check($faultEncodeB58));
    $assertRejects(
        'suite9_real_vendor',
        'Real fault-injected Base58Check encoder -> PROVIDER_FAILURE',
        FailureReason::PROVIDER_FAILURE,
        static fn (): PublicAddressResult => $svcFaultEncode->derive(REAL_TV1_XPUB, [0, 1], $mainnet, AddressPolicy::P2PKH),
    );

    $badOutputEncodeB58 = new TuupolaBase58CheckAdapter(
        encodeOverride: static fn (): string => '0OIl',
    );
    $assertRejects(
        'suite9_real_vendor',
        'Real TuupolaBase58CheckAdapter::encode rejects non-Base58 output "0OIl" -> PROVIDER_FAILURE',
        FailureReason::PROVIDER_FAILURE,
        static fn (): string => $badOutputEncodeB58->encode(str_repeat("\x00", 21)),
    );

    // Direct Simplito Issue #50 obligations: x === 0, x >= FIELD_PRIME, tweak === 0 (valid vs invalid parent), tweak === 1, tweak === n-1 -> infinity, tweak === n -> MALFORMED_INPUT, post-parse validate() fault -> PROVIDER_FAILURE.
    $realEcc = new SimplitoSecp256k1Adapter();
    $genBin = (string) hex2bin(GENERATOR_HEX);
    $doubleGenBin = (string) hex2bin(DOUBLE_GENERATOR_HEX);
    $orderMinusOneBin = (string) hex2bin(ORDER_MINUS_ONE_HEX);
    $offCurve33 = "\x02" . str_repeat("\x00", 31) . "\x05";

    $assertCheck('suite9_real_vendor', 'Simplito admit(G) returns exact canonical 33B G', $realEcc->admit($genBin) === $genBin);
    $assertRejects(
        'suite9_real_vendor',
        'Simplito admit(x === 0) -> MALFORMED_INPUT',
        FailureReason::MALFORMED_INPUT,
        static fn (): string => $realEcc->admit("\x02" . str_repeat("\x00", 32)),
    );
    $assertRejects(
        'suite9_real_vendor',
        'Simplito admit(x >= FIELD_PRIME) -> MALFORMED_INPUT (blocks raw mod-p reduction)',
        FailureReason::MALFORMED_INPUT,
        static fn (): string => $realEcc->admit("\x02" . str_repeat("\xff", 32)),
    );
    $assertCheck(
        'suite9_real_vendor',
        'Simplito addScalar(G, 0) -> finite(G)',
        $realEcc->addScalar($genBin, str_repeat("\x00", 32))->compressedPublicKey() === $genBin,
    );
    $assertRejects(
        'suite9_real_vendor',
        'Simplito addScalar(offCurve, 0) -> MALFORMED_INPUT (C3 zero-tweak invalid-parent regression)',
        FailureReason::MALFORMED_INPUT,
        static fn (): PointAdditionOutcome => $realEcc->addScalar($offCurve33, str_repeat("\x00", 32)),
    );
    $assertCheck(
        'suite9_real_vendor',
        'Simplito addScalar(G, 1) -> finite(2G)',
        $realEcc->addScalar($genBin, str_repeat("\x00", 31) . "\x01")->compressedPublicKey() === $doubleGenBin,
    );
    $infOutcome = $realEcc->addScalar($genBin, $orderMinusOneBin);
    $assertCheck('suite9_real_vendor', 'Simplito addScalar(G, n - 1) -> PointAdditionOutcome::infinity()', $infOutcome->isInfinity());
    $assertRejects(
        'suite9_real_vendor',
        'Simplito addScalar(G, n) -> MALFORMED_INPUT (no mod-n reduction)',
        FailureReason::MALFORMED_INPUT,
        static fn (): PointAdditionOutcome => $realEcc->addScalar($genBin, SECP256K1_N_BIN),
    );

    $faultValidateEcc = new SimplitoSecp256k1Adapter(
        validateOverride: static fn (): array => ['result' => false, 'reason' => 'simulated-post-parse-failure'],
    );
    $assertRejects(
        'suite9_real_vendor',
        'Simplito post-parse validate()["result"] !== true -> PROVIDER_FAILURE (Issue #50)',
        FailureReason::PROVIDER_FAILURE,
        static fn (): string => $faultValidateEcc->admit($genBin),
    );

    $faultRoundTripEcc = new SimplitoSecp256k1Adapter(
        roundTripOverride: static fn (): string => DOUBLE_GENERATOR_HEX,
    );
    $assertRejects(
        'suite9_real_vendor',
        'Simplito non-canonical round-trip mismatch -> PROVIDER_FAILURE (Issue #50)',
        FailureReason::PROVIDER_FAILURE,
        static fn (): string => $faultRoundTripEcc->admit($genBin),
    );

    // -------------------------------------------------------------------------
    // Print Structured Summary & Separate Informational Real-Vendor Cold Report
    // -------------------------------------------------------------------------

    restore_error_handler();
    $totalChecks = array_sum($counts);

    echo "=== PIP-0003 M05 Concrete Public PHP API Freeze Probe ===\n";
    echo 'PHP Runtime: ' . PHP_VERSION . ' (zend.exception_ignore_args=' . (string) ini_get('zend.exception_ignore_args') . ', opcache.enable_cli=' . (string) ini_get('opcache.enable_cli') . ")\n";
    echo 'Pinned M06 Digest: ' . BitcoinPackBuilder::M06_DIGEST . "\n";
    echo 'Pinned M07 Digest: ' . BitcoinPackBuilder::M07_DIGEST . "\n";
    foreach ($budgetStats as $profileName => $st) {
        echo sprintf(
            "Cold Setup Gate [< 131,072 B] %s: median_peak=%d B (%.2f KiB), max_peak=%d B (%.2f KiB), median_retained=%d B, median=%.2f us, p95=%.2f us, crossings=%d/%d\n",
            $profileName,
            $st['median_peak_bytes'],
            $st['median_peak_bytes'] / 1024.0,
            $st['max_peak_bytes'],
            $st['max_peak_bytes'] / 1024.0,
            $st['median_retained_bytes'],
            $st['median_us'],
            $st['p95_us'],
            $st['crossings_over_131072_bytes'],
            $st['samples'],
        );
    }
    echo sprintf(
        "Informational Real-Vendor Cold First-Use Cost [separate from < 128 KiB setup gate]: autoload_retained=%d B (%.2f KiB), autoload_peak=%d B (%.2f KiB) | new Elliptic\\EC('secp256k1') retained=%d B (%.2f KiB), peak=%d B (%.2f KiB), wall=%.2f us\n",
        $autoloadRetainedBytes,
        $autoloadRetainedBytes / 1024.0,
        $autoloadPeakBytes,
        $autoloadPeakBytes / 1024.0,
        $ecColdRetainedBytes,
        $ecColdRetainedBytes / 1024.0,
        $ecColdPeakBytes,
        $ecColdPeakBytes / 1024.0,
        $ecColdWallUs,
    );
    echo 'Checks Passed: ' . $totalChecks . '/' . $totalChecks . ' (' . json_encode($counts, JSON_THROW_ON_ERROR) . ")\n";
    echo "RESULT: PASS\n";
}
