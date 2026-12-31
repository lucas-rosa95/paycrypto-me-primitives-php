<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Protocol-agnostic core exception.
 * - Fixed safe message ($reason->value), code 0, previous = null.
 * - Never embeds sensitive values or vendor exception messages.
 * - Optional safe ASCII slug $detailCode carries setup or protocol-internal diagnostic codes.
 * - Optional closed $setupDiagnostic is structurally null for every non-INVALID_DEFINITION reason.
 *
 * @internal
 */
final class CoreException extends \RuntimeException
{
    public readonly ?string $detailCode;
    public readonly ?SetupDiagnostic $setupDiagnostic;

    public function __construct(
        public readonly CoreFailureReason $reason,
        ?string $detailCode = null,
        #[\SensitiveParameter]
        ?SetupDiagnostic $setupDiagnostic = null,
    ) {
        if ($detailCode !== null && preg_match('/\A[a-z0-9._:-]{1,64}\z/', $detailCode) === 1) {
            $this->detailCode = $detailCode;
        } else {
            $this->detailCode = null;
        }
        $this->setupDiagnostic = ($reason === CoreFailureReason::INVALID_DEFINITION) ? $setupDiagnostic : null;
        parent::__construct($reason->value, 0, null);
    }
}
