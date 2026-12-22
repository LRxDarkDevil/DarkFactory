"""Serialized operations and the request check order."""

import logging
from concurrent.futures import Future
from queue import Empty, SimpleQueue
from threading import Lock, Thread

from routes import exposure_args, historical_day, issue, resolve, split, summary_time
from state import State
from storage import Store, compact_document, decode, encode, read_document
from validation import APIError, require, reset, validate


class Service:
    def __init__(self, database):
        self.store = Store(database)
        self.lock = Lock()
        self.read_gate = Lock()
        self.planning = False
        self.pending = SimpleQueue()
        self.worker = Thread(target=self.process, name="request-journal", daemon=True)
        self.worker.start()

    def close(self):
        self.pending.put(None)
        self.worker.join()
        self.store.db.close()

    def process(self):
        while (first := self.pending.get()) is not None:
            batch = [first]
            # Collect concurrent writes before syncing the journal to disk.
            try:
                if first[1][2] == "POST":
                    batch.append(self.pending.get(timeout=0.0005))
                while batch[-1] is not None and len(batch) < 50:
                    batch.append(self.pending.get_nowait())
                    if batch[-1] is None:
                        break
            except Empty:
                pass

            closing = batch[-1] is None
            if closing:
                batch.pop()
            with self.lock:
                try:
                    self.commit_batch(batch)
                except Exception:
                    logging.exception("Request batch failed")
                    self.store.db.rollback()
                    self.store.reload()
                    for future, _ in batch:
                        if not future.done():
                            future.set_result(issue(500, "internal_error", "Request could not be completed"))
            if closing:
                return

    def commit_batch(self, batch):
        ready = []
        for future, args in batch:
            route = args[0]
            # Publish preceding writes before planning opens the concurrent read path.
            if route and route.name == "plan" and ready:
                self.sync(ready)
                ready = []
            result = self.answer(*args)
            if args[2] == "GET" and not self.store.db.in_transaction:
                # A read of committed state need not wait behind the rest of
                # the batch, including unrelated historical queries.
                future.set_result(result)
            else:
                ready.append((future, result))
        self.sync(ready)

    def sync(self, ready):
        try:
            self.store.db.commit()
        except Exception:
            self.store.db.rollback()
            raise
        for future, result in ready:
            future.set_result(result)


    def answer(self, *args):
        try:
            return self.authorized(*args)
        except APIError as error:
            return error.status, error.body

    def request(self, method, url, headers, raw_body):
        reply = self.dispatch(method, url, headers, raw_body)
        return reply.result() if isinstance(reply, Future) else reply

    def dispatch(self, method, url, headers, raw_body):
        path, query = split(url)
        route, target = resolve(method, path)
        try:
            if route and route.name == "health":
                return 200, {"status": "ok"}
            if route and route.name == "export":
                with self.lock:
                    initial = self.store.state.initial
                    history_floor = self.store.state.history_floor
                    import_floor = self.store.state.import_floor
                    events = self.store.events.copy()
                return 200, compact_document(initial, events, history_floor, import_floor)
            if route and route.name in ("reset", "import"):
                return self.replace(route.name, self.parse(raw_body))
            args = (route, target, method, path, query, headers, raw_body)
            if method == "GET":
                # A plan search reads a committed snapshot until it is ready to journal.
                with self.read_gate:
                    if self.planning:
                        return self.answer(*args)
            future = Future()
            self.pending.put((future, args))
            return future
        except APIError as error:
            return error.status, error.body

    @staticmethod
    def parse(raw_body):
        try:
            return decode(raw_body)
        except (ValueError, TypeError, RecursionError):
            raise APIError(422, "validation_failed", "Malformed JSON body") from None

    def replace(self, operation, body):
        if operation == "reset":
            reset(body)
            state, events = State(body), []
        else:
            state, events = read_document(body)
        with self.lock:
            self.store.replace(state, events)
        return 204, None

    def authorized(self, route, target, method, path, query, headers, raw_body):
        state = self.store.state
        authorization = headers.get("Authorization", "")
        scheme, sep, token = authorization.partition(" ")
        caller = state.tokens.get(token) if sep and scheme.lower() == "bearer" else None
        if caller is None:
            return issue(401, "unauthenticated", "A valid bearer token is required")
        if route is None:
            return issue(404, "not_found", "Route not found")
        if caller[0] not in route.roles:
            return issue(403, "forbidden", "Caller is not permitted to use this route")

        if route.resource == "deployment":
            record = state.deployment(target, caller)
        elif route.resource == "advisory":
            record = state.advisory(target)

        name = route.name
        if method == "GET":
            if name == "deployment":
                return 200, {"deployment": state.deployment_at(target, historical_day(state, query))}
            if name == "read_advisory":
                return 200, {"advisory": record}
            if name == "exposures":
                return 200, state.exposure_page(caller, *exposure_args(state, caller, query))
            return 200, state.summary_at(*summary_time(state, query))

        body = self.parse(raw_body)
        validate(name, body, record["ecosystem"] if route.resource == "advisory" else None)
        key = headers.get("Idempotency-Key")
        require(type(key) is str and 1 <= len(key) <= 200,
                "Idempotency-Key must have 1 to 200 characters")
        if target is not None:
            parts = path.split("/")
            parts[2] = target
            path = "/".join(parts)
        previous = state.replies.get((caller, key))
        if previous is not None:
            original_path, original_body, status, reply = previous
            if path == original_path and encode(body) == encode(original_body):
                return status, reply
            return issue(409, "idempotency_key_reuse", "Key was used for a different request")

        try:
            if name == "plan":
                with self.read_gate:
                    self.planning = True
                try:
                    status, reply = state.prepare(name, target, body, caller)
                finally:
                    with self.read_gate:
                        self.planning = False
            else:
                status, reply = state.prepare(name, target, body, caller)
        except APIError as error:
            status, reply = error.status, error.body
        self.store.record((caller, path, key, body, status, reply))
        return status, reply
