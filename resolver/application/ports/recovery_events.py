"""Publisher port for recovery lifecycle events. Infrastructure calls this port."""

_PUBLISHER = {"fn": None}


def bind_recovery_event_publisher(fn):
    _PUBLISHER["fn"] = fn


def publish_recovery_lifecycle(database, event, admit=None, followups=None):
    fn = _PUBLISHER.get("fn")
    if not callable(fn):
        return {
            "published": False,
            "reason": "event_bus_unbound",
            "authority": "none",
            "physical_writes": False,
            "execution_authorized": False,
        }
    if followups:
        return fn(database, event, admit=admit, followups=followups)
    return fn(database, event, admit=admit)


def recovery_event_bus_shares_database(database):
    fn = _PUBLISHER.get("shares")
    return bool(callable(fn) and fn(database))


def bind_recovery_event_database_check(fn):
    _PUBLISHER["shares"] = fn


def publish_recovery_write(database, event, writer, connect, followups=None):
    """Commit a business write with its lifecycle event when they share a database.

    A crash between a separate commit and publish must not leave the write
    durable and the event missing. When the bound bus uses another database,
    the write still commits first and publication stays best-effort.
    """
    followups = list(followups or [])
    if recovery_event_bus_shares_database(database):
        def admit(db):
            writer(db)

        try:
            return publish_recovery_lifecycle(
                database, event, admit=admit, followups=followups or None
            )
        except Exception as exc:
            if "incident_outbox_conflict" not in str(exc):
                raise
            return {
                "published": True,
                "duplicate": True,
                "reason": "already_published",
                "authority": "none",
                "physical_writes": False,
                "execution_authorized": False,
            }
    with closing_connection(connect, database) as db:
        db.execute("BEGIN IMMEDIATE")
        writer(db)
        db.commit()
    result = publish_recovery_lifecycle(database, event)
    if followups:
        result = dict(result or {})
        result["followups"] = [publish_recovery_lifecycle(database, follow) for follow in followups]
    return result


def closing_connection(connect, database):
    from contextlib import closing

    return closing(connect(database))
