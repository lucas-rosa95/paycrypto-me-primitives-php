<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\HmacSha512;

final class SpyHmacSha512 implements HmacSha512
{
    public int $calls = 0;

    /** @var list<array{key: mixed, data: mixed}> */
    public array $callsLog = [];

    /**
     * @param ?\Closure(mixed, mixed, int): string $handler
     */
    public function __construct(
        private readonly ?\Closure $handler = null,
    ) {}

    public function mac(
        #[\SensitiveParameter]
        mixed $key,
        #[\SensitiveParameter]
        mixed $data,
    ): string {
        ++$this->calls;
        $this->callsLog[] = ['key' => $key, 'data' => $data];

        if ($this->handler !== null) {
            return ($this->handler)($key, $data, $this->calls);
        }

        if (!is_string($key) || !is_string($data)) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return hash_hmac('sha512', $data, $key, true);
    }
}
