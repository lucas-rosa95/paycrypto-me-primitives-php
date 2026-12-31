<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\Base58Check;

final class SpyBase58Check implements Base58Check
{
    public int $decodeCalls = 0;
    public int $encodeCalls = 0;

    /** @var list<mixed> */
    public array $decodeInputs = [];

    /** @var list<mixed> */
    public array $encodeInputs = [];

    /**
     * @param ?\Closure(mixed): string $decodeHandler
     * @param ?\Closure(mixed): string $encodeHandler
     */
    public function __construct(
        private readonly ?Base58Check $inner = null,
        private readonly ?\Closure $decodeHandler = null,
        private readonly ?\Closure $encodeHandler = null,
    ) {}

    public function decode(
        #[\SensitiveParameter]
        mixed $text,
    ): string {
        ++$this->decodeCalls;
        $this->decodeInputs[] = $text;

        if ($this->decodeHandler !== null) {
            return ($this->decodeHandler)($text);
        }

        if ($this->inner !== null) {
            return $this->inner->decode($text);
        }

        if (!is_string($text) || $text === '') {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return str_repeat("\x00", 78);
    }

    public function encode(
        #[\SensitiveParameter]
        mixed $payload,
    ): string {
        ++$this->encodeCalls;
        $this->encodeInputs[] = $payload;

        if ($this->encodeHandler !== null) {
            return ($this->encodeHandler)($payload);
        }

        if ($this->inner !== null) {
            return $this->inner->encode($payload);
        }

        if (!is_string($payload) || $payload === '') {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return '1111111111111111111114oLvT2';
    }
}
