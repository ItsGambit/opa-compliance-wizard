<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/**
 * What happens to a message after it is stored. The default does nothing more: messages stay in the store.
 * A later way to pass messages on (for example to a mailbox) implements this and is set as 'deliverer' in the settings file.
 * deliver() runs after the message is safely stored; if it throws, the message is still stored and the sender still gets "sent".
 */
interface Deliverer
{
    /** @param array<string,mixed> $record id, received, type, message, email, version */
    public function deliver(array $record): void;
}

final class StoreOnly implements Deliverer
{
    public function deliver(array $record): void
    {
    }
}
