<?php

namespace Klsoft\Yii3KeycloakAuthz;

final class PermissionTicketResponse
{
    public function __construct(
        public readonly string $realm,
        public readonly string $asUri,
        public readonly string $ticket)
    {
    }
}
