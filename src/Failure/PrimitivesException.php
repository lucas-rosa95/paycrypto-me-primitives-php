<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Failure;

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
