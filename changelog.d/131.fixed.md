distinguish an unspecified TTL from an explicit one: on update, providers whose
API keeps the current TTL no longer reset it to 3600 when `--ttl` is not given,
and several providers that ignored `--ttl` on update now apply it
