<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class EnvironmentCheck
{
    /** @var array<string, bool> */
    private array $facilities;

    /** @param mixed $facilities array<string, bool> validated & rebuilt to drop PHP reference aliases */
    public function __construct(#[\SensitiveParameter] mixed $facilities = [])
    {
        if (!is_array($facilities)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-environment-facilities');
        }
        $clean = [];
        foreach ($facilities as $name => $ok) {
            if (!is_string($name) || $name === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-environment-facility');
            }
            if (!is_bool($ok)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-environment-facility');
            }
            $clean[$name] = $ok;
        }
        $this->facilities = $clean;
    }

    public function verify(): void
    {
        foreach ($this->facilities as $ok) {
            if ($ok !== true) {
                throw new CoreException(CoreFailureReason::ENVIRONMENT_FAILURE, 'missing-facility');
            }
        }
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}
