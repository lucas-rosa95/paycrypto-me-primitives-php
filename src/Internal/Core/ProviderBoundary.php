<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Policy P3 unified provider boundary: every delegated provider call is wrapped by exactly one
 * boundary kind. Allowed adapter-normalized reasons are preserved (fresh exception, no detail,
 * no previous/foreign stack frames); everything else becomes PROVIDER_FAILURE.
 *
 * @internal
 */
final readonly class ProviderBoundary
{
    /** @var array<string, array<string, true>> */
    private const array ALLOWED = [
        'input-admitting' => [
            'malformed_input' => true,
            'environment_failure' => true,
            'provider_failure' => true,
        ],
        'internal-stage' => [
            'environment_failure' => true,
            'provider_failure' => true,
        ],
    ];

    /**
     * @template T
     * @param callable(): T $call
     * @return T
     */
    public static function call(ProviderBoundaryKind $kind, #[\SensitiveParameter] callable $call): mixed
    {
        try {
            return $call();
        } catch (CoreException $e) {
            $reason = isset(self::ALLOWED[$kind->value][$e->reason->value])
                ? $e->reason
                : CoreFailureReason::PROVIDER_FAILURE;

            throw new CoreException($reason);
        } catch (\Throwable) {
            throw new CoreException(CoreFailureReason::PROVIDER_FAILURE);
        }
    }
}
