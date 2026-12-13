/* Wuhu's C ABI over hyper, rustls and tungstenite: an HTTP/1.1 and HTTP/2 client and server, WebSockets,
 * raw byte streams, listeners and connected UDP, over TCP, TLS and Unix sockets.
 *
 * Threading: every function may be called from any thread. The library runs one multi-threaded
 * runtime per process, created on first use. Callbacks run on one of its threads and must not
 * block. A callback may call any function of the library, the wn_*_free of the handle whose
 * operation it answers included. No panic crosses this boundary: a panic inside an operation
 * ends it with WN_ERROR.
 *
 * Handles are owned by the caller and released with their wn_*_free, which never waits and is safe
 * while operations on the handle are pending: those end with WN_CANCELLED. No call may use a
 * handle while it is being freed or afterwards. Every handle also has a wn_*_abort, which ends
 * what the handle stands for at once (its pending operations and later ones with WN_ERROR,
 * WN_E_STATE) and, unlike free, may race any other call on the handle.
 *
 * A connection the library closes by itself is closed in two steps: it ends its write side
 * (close_notify under TLS, then FIN), then reads and discards what the peer still sends until
 * the peer's end, until the peer has sent nothing for one second after acknowledging all that
 * was written, or for thirty seconds in all, and only then closes the descriptor;
 * WN_SERVER_CONNECTION_CLOSED follows that. So what it wrote whole is the peer's whole.
 * wn_*_abort, wn_server_close_connections and the frees close at once, except that
 * wn_websocket_free lets a close under way finish (see there). What is unacknowledged is asked
 * of the system (SIOCOUTQ on Linux, where a Unix socket answers what its peer has not read;
 * SO_NWRITE on Apple platforms); a transport for which the system has no answer counts as
 * acknowledged, so the idle second alone applies to it.
 *
 * Asynchronous operations take a result to fill, a context and a callback:
 *
 *     wn_status wn_x(handle, ..., wn_result *out, void *context, wn_callback callback);
 *
 * When the answer is at hand the call fills *out, returns its status (never WN_PENDING) and the
 * callback is not called. Otherwise, with a callback, it returns WN_PENDING, leaves *out alone and
 * calls the callback exactly once, with the result; that call may come before the first one
 * returns. With a NULL callback it never waits: WN_PENDING then means that nothing was at hand and
 * nothing was started, so a caller asks once without a callback and suspends only on WN_PENDING.
 * Each handle has two slots, WN_IN and WN_OUT, and holds at most one pending operation in each:
 * what reads or waits (read, receive, accept, head, opened, closed) takes WN_IN, what writes
 * (write, send, finish, close, stop_accepting) takes WN_OUT. A second operation for an occupied
 * slot ends with WN_ERROR and WN_E_BUSY. wn_cancel ends the operation pending in one slot.
 *
 * WN_CANCELLED answers only wn_cancel, or an operation whose handle was freed under it. An
 * operation ended by its handle's abort, or made after the abort or after the handle failed
 * (a connect or handshake that did not succeed), is WN_ERROR, WN_E_STATE.
 *
 * A delivered result (returned or passed to a callback) owns its handle, when it names one, and
 * its buffer, always: the receiver releases the buffer exactly once with wn_buffer_free, an empty
 * one included, and may do so on any thread at any time. Nothing else in a result is borrowed, so
 * a callback copies the struct and returns.
 *
 * Bytes passed in (pointer and length) are borrowed for the call only and copied at most once.
 *
 * A string list is how heads cross, in one buffer: a little-endian uint32 count, then for each
 * string a little-endian uint32 length and that many bytes (UTF-8, unaligned, no terminator).
 * A header list is a string list of name, value, name, value, in order; a name may repeat.
 *
 * An address is text: "127.0.0.1:8080", "[::1]:8080", or "unix:/run/x.sock".
 *
 * A connection to a name with several addresses is the first that connects: they are tried in
 * the resolver's order, each started when the one before it failed or has taken 250 ms.
 *
 * On Windows: there are no Unix sockets, so a non-empty `unix_path` is WN_E_INVALID; ports are
 * not shared, so `reuse_port` fails with WN_E_IO; a descriptor is a SOCKET, whose value fits
 * an int; where a result's value is an errno, it is the Winsock error instead (10061 for a
 * refused connection); and the system has no answer to what is unacknowledged. */
#ifndef WUHU_NET_H
#define WUHU_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The number of this header's revision; a library built from another answers another. */
#define WN_ABI 1
uint32_t wn_abi(void);

typedef enum wn_status {
  WN_OK = 0,
  /* Only ever returned, never delivered: see above. */
  WN_PENDING = 1,
  /* The thing read has ended: a body's last chunk was already read, a stream's peer finished
   * writing, a WebSocket closed. */
  WN_END = 2,
  WN_CANCELLED = 3,
  /* code is a wn_error, value its detail, buffer a message (UTF-8) for people. */
  WN_ERROR = 4,
} wn_status;

typedef enum wn_error {
  WN_E_OTHER = 0,
  /* A system call failed; value is its errno, or 0. */
  WN_E_IO = 1,
  /* The connection could not be made (refused, unreachable); value is the errno, or 0. */
  WN_E_CONNECT = 2,
  WN_E_CONNECT_TIMEOUT = 3,
  /* A name did not resolve. */
  WN_E_RESOLVE = 4,
  /* The TLS handshake failed for a reason other than the peer's certificate. */
  WN_E_TLS = 5,
  /* The peer's certificate was not accepted: untrusted, expired, or for another name. */
  WN_E_CERTIFICATE = 6,
  /* The peer closed or reset the connection under the operation. */
  WN_E_CLOSED = 7,
  /* A TLS peer closed without close_notify. */
  WN_E_UNCLEAN_CLOSE = 8,
  /* The response head did not arrive within the request's head timeout. */
  WN_E_DEADLINE = 9,
  /* No byte arrived within a read inactivity timeout. */
  WN_E_READ_TIMEOUT = 10,
  /* The peer broke HTTP or WebSocket framing. */
  WN_E_PROTOCOL = 11,
  /* An argument was refused: a URL, a header, a PEM, an option; nothing was started. */
  WN_E_INVALID = 12,
  /* A request body passed the server's maximum; value is that maximum. */
  WN_E_BODY_TOO_LARGE = 13,
  /* A WebSocket frame (value 0) or message (value 1) passed its limit. */
  WN_E_MESSAGE_TOO_LARGE = 14,
  /* The server answered a WebSocket handshake with something other than 101: value is the HTTP
   * status, buffer a string list of the reason phrase, the response's header list and, last, the
   * body read so far (at most the request's refusal_body_bytes). */
  WN_E_UPGRADE_REFUSED = 15,
  /* An operation of this kind is already pending on the handle. */
  WN_E_BUSY = 16,
  /* The handle can no longer do this: answered twice, written after finish, used after abort. */
  WN_E_STATE = 17,
  /* The runtime could not start. */
  WN_E_RUNTIME = 18,
} wn_error;

/* Bytes the library owns, lent until wn_buffer_free; `owner` is opaque. The bytes never move or
 * change while the buffer lives, so they may back another object without a copy. */
typedef struct wn_buffer {
  const uint8_t *bytes;
  size_t len;
  void *owner[4];
} wn_buffer;

void wn_buffer_free(wn_buffer *buffer);

/* Each operation says what it puts in code, value, handle and buffer; the rest are zero or empty. */
typedef struct wn_result {
  wn_status status;
  uint32_t code;
  uint64_t value;
  void *handle;
  wn_buffer buffer;
} wn_result;

typedef void (*wn_callback)(void *context, const wn_result *result);

/* A liveness probe: completes with WN_OK on a runtime thread once the runtime has run it.
 * It never answers in place and a NULL callback is WN_ERROR, WN_E_INVALID; a runtime that
 * is stuck never answers. */
wn_status wn_runtime_ping(wn_result *out, void *context, wn_callback callback);

typedef enum wn_slot {
  WN_IN = 0,
  WN_OUT = 1,
} wn_slot;

/* Ends the operation pending in `slot` of `handle` (any handle of this library that has
 * operations) with WN_CANCELLED; nothing happens when none is pending or its answer is already on
 * its way. Unlike an abort the handle stays usable: nothing read is lost, and a cancelled write
 * may have written a prefix of its bytes. It may race any other call on the handle but its free. */
void wn_cancel(void *handle, wn_slot slot);

/* ---- Trust ------------------------------------------------------------------------------ */

/* Whose certificates a TLS client accepts. A trust is immutable and may be shared and freed
 * while clients made with it live on. */
typedef struct wn_trust wn_trust;

typedef enum wn_trust_kind {
  /* The platform's verifier: Security.framework on Apple platforms, the system store on Linux. */
  WN_TRUST_SYSTEM = 0,
  /* Only chains to the given roots. */
  WN_TRUST_ROOTS = 1,
  /* The platform's verifier with the given roots added. WN_E_INVALID on Android, whose verifier
   * takes none. */
  WN_TRUST_SYSTEM_AND_ROOTS = 2,
  /* Any certificate, unverified: for tests and for peers authenticated another way. */
  WN_TRUST_ANYONE = 3,
} wn_trust_kind;

/* handle: the wn_trust. `roots_pem` is one or more PEM certificates. */
wn_status wn_trust_new(wn_trust_kind kind, const uint8_t *roots_pem, size_t roots_pem_len, wn_result *out);
void wn_trust_free(wn_trust *trust);

/* ---- HTTP client ------------------------------------------------------------------------ */

/* A connection pool. HTTPS offers h2 and http/1.1 by ALPN; plain HTTP is HTTP/1.1. It follows no
 * redirect, stores no cookie and decodes no content coding. */
typedef struct wn_client wn_client;
/* One request and its response. */
typedef struct wn_exchange wn_exchange;

typedef struct wn_client_config {
  /* NULL: WN_TRUST_SYSTEM. */
  const wn_trust *trust;
  /* A bound on name resolution, the TCP connect and the TLS handshake together; 0 for none. */
  uint32_t connect_timeout_ms;
  /* How long an unused connection is kept; 0 keeps none between requests. */
  uint32_t pool_idle_timeout_ms;
  /* Unused connections kept per origin; 0 keeps none, as an idle timeout of 0. */
  uint32_t pool_max_idle_per_origin;
  /* While an HTTP/2 connection has open streams and has read nothing for this long, a PING is
   * sent; a connection that does not acknowledge it within the timeout is closed and its streams
   * end with WN_E_CLOSED. An interval of 0 sends none; a timeout of 0 with an interval is 20
   * seconds. */
  uint32_t http2_keepalive_interval_ms;
  uint32_t http2_keepalive_timeout_ms;
  bool http1_only;
  /* A string list of host, address pairs: a connection for `host` goes to that IP address (the
   * URL's port, name and certificate checks unchanged) without resolving the name. A host is
   * matched whatever its case, in the list and in the URL. */
  const uint8_t *pinned;
  size_t pinned_len;
} wn_client_config;

/* handle: the wn_client. */
wn_status wn_client_new(const wn_client_config *config, wn_result *out);
/* Closes idle connections; exchanges in flight keep theirs until they end. */
void wn_client_free(wn_client *client);

typedef enum wn_body_kind {
  WN_BODY_NONE = 0,
  /* `body` and `body_len` are the whole body. */
  WN_BODY_BYTES = 1,
  /* The body is written with wn_exchange_write and ended with wn_exchange_finish;
   * `body_length` is its length when known, else -1. */
  WN_BODY_STREAM = 2,
} wn_body_kind;

typedef struct wn_request_options {
  /* A string list: the method, the absolute URL (http or https), then the header list. The
   * library adds Host, and Content-Length or Transfer-Encoding from the body, unless given. */
  const uint8_t *head;
  size_t head_len;
  /* Non-empty: connect to this Unix socket and send the request there (the URL then gives only
   * Host and the target, and must be http): Host is the URL's authority unless the header list
   * has one. */
  const uint8_t *unix_path;
  size_t unix_path_len;
  /* A bound from the send to the response head; 0 for none. Past it the exchange ends with
   * WN_E_DEADLINE. The body is not bounded. */
  uint32_t head_timeout_ms;
  /* A bound on each wait for the response: a wn_exchange_head or wn_exchange_read that stays
   * pending this long ends the exchange with WN_E_READ_TIMEOUT; 0 for none. A response that
   * keeps arriving is not bounded, and nothing is timed while no call is pending. */
  uint32_t read_timeout_ms;
  wn_body_kind body_kind;
  const uint8_t *body;
  size_t body_len;
  int64_t body_length;
} wn_request_options;

/* Starts the request. handle: the wn_exchange. WN_E_INVALID for a head the library cannot send. */
wn_status wn_client_send(wn_client *client, const wn_request_options *request, wn_result *out);

/* One chunk of a WN_BODY_STREAM body. It completes once the chunk before it was taken by the
 * transport, so at most one chunk is queued: that lag is the backpressure. WN_E_STATE when the
 * body is not WN_BODY_STREAM or was finished; WN_E_CLOSED when the request already failed or was
 * answered before its body ended. */
wn_status wn_exchange_write(wn_exchange *exchange, const uint8_t *bytes, size_t len, wn_result *out, void *context, wn_callback callback);
/* The body's end. */
void wn_exchange_finish(wn_exchange *exchange);

/* The response head. code: the status; value: the version (10, 11 or 20); buffer: a string list
 * of the reason phrase (empty over HTTP/2), then the header list. Informational responses are
 * skipped. A connection that could not be made fails here, with the codes wn_stream_opened
 * answers (WN_E_CONNECT, WN_E_CONNECT_TIMEOUT, WN_E_RESOLVE, WN_E_TLS, WN_E_CERTIFICATE). An
 * exchange that ended with an error answers that error to every later wn_exchange_head and
 * wn_exchange_read. WN_E_STATE once the head was taken. */
wn_status wn_exchange_head(wn_exchange *exchange, wn_result *out, void *context, wn_callback callback);
/* The next chunk of the response body, after the head: WN_OK with a non-empty buffer, or WN_END.
 * Nothing is read from the connection beyond what was asked for, apart from the transport's own
 * window. WN_E_STATE before the head was taken. */
wn_status wn_exchange_read(wn_exchange *exchange, wn_result *out, void *context, wn_callback callback);

/* Ends the exchange now: over HTTP/1.1 its connection closes, over HTTP/2 its stream is reset. */
void wn_exchange_abort(wn_exchange *exchange);
/* Aborts an exchange whose response body was not read to its end; one that was returns its
 * connection to the pool. */
void wn_exchange_free(wn_exchange *exchange);

/* ---- WebSocket -------------------------------------------------------------------------- */

typedef struct wn_websocket wn_websocket;

typedef struct wn_websocket_config {
  /* The largest frame and the largest message (after reassembly) accepted; a larger one fails
   * the connection with close code 1009 and the receive with WN_E_MESSAGE_TOO_LARGE. The library
   * then proceeds as after wn_websocket_close with 1009: it waits for the peer's close frame up
   * to close_timeout_ms and closes the transport; the caller only frees. 0 for either bounds
   * nothing. */
  uint64_t max_frame_bytes;
  uint64_t max_message_bytes;
  /* Bytes of sent messages, frame headers included, that may be queued unwritten while
   * wn_websocket_send still completes at once. */
  uint32_t send_buffer_bytes;
  /* How long a close may take from its close frame to the closed transport: the wait for the
   * peer's close frame and the two steps of closing the transport. Past it the transport is
   * closed outright. 0 is no bound. */
  uint32_t close_timeout_ms;
} wn_websocket_config;

typedef struct wn_websocket_request {
  /* A string list: the URL (ws, wss, http or https), then the header list; the library adds the
   * handshake's own headers. A Sec-WebSocket-Protocol header offers subprotocols. */
  const uint8_t *head;
  size_t head_len;
  /* As in wn_request_options. */
  const uint8_t *unix_path;
  size_t unix_path_len;
  /* NULL: WN_TRUST_SYSTEM. */
  const wn_trust *trust;
  /* A bound on connecting and the handshake together; 0 for none. */
  uint32_t connect_timeout_ms;
  uint32_t refusal_body_bytes;
  wn_websocket_config config;
} wn_websocket_request;

/* Starts connecting. handle: the wn_websocket, on which wn_websocket_opened says how it went.
 * Sends and a close made before the handshake ended are queued and go out once it has. */
wn_status wn_websocket_connect(const wn_websocket_request *request, wn_result *out);
/* Completes when the handshake has. buffer: the response's header list; on a WebSocket made by
 * wn_request_upgrade it completes at once, with an empty list. */
wn_status wn_websocket_opened(wn_websocket *websocket, wn_result *out, void *context, wn_callback callback);

typedef enum wn_message_kind {
  WN_MESSAGE_TEXT = 1,
  WN_MESSAGE_BINARY = 2,
  WN_MESSAGE_PING = 9,
  WN_MESSAGE_PONG = 10,
} wn_message_kind;

/* The next message. WN_OK: code is WN_MESSAGE_TEXT (valid UTF-8) or WN_MESSAGE_BINARY, buffer the
 * payload. WN_END: the peer's close frame arrived (code its close code, 1005 for a frame without
 * one, buffer its reason), or the transport ended after our close frame without one from the
 * peer (code 0, empty buffer). A ping is answered by the library, and neither it nor a pong is
 * delivered; while the transport is not taking bytes at most one pong waits, the latest ping's,
 * so a peer that pings without reading queues nothing more. The socket is read only to answer
 * this call, so a caller that stops asking stops the peer. A peer that breaks the protocol is
 * sent a close frame (1002, or 1007 for text that is not UTF-8) and the transport is closed as
 * after any close; this receive and every later one is WN_ERROR, WN_E_PROTOCOL. */
wn_status wn_websocket_receive(wn_websocket *websocket, wn_result *out, void *context, wn_callback callback);

/* With this flag a send completes only when its bytes were written to the transport. */
#define WN_SEND_UNTIL_WRITTEN 1u

/* Sends one message of `kind` (text, binary, ping or pong). It completes at once while the
 * unwritten bytes stay within send_buffer_bytes, otherwise when its own bytes were written. Sends
 * are written in the order they were made. More than one may be pending, the exception to one
 * operation per slot: wn_cancel then ends the wait of every pending send, and their messages
 * stay queued. WN_E_INVALID, and nothing is sent, for text that is not UTF-8, a ping or pong of
 * more than 125 bytes or another kind; WN_E_STATE once a close frame was sent or received;
 * WN_E_CLOSED once the transport broke, which is also how sends still unwritten then end. */
wn_status wn_websocket_send(wn_websocket *websocket, wn_message_kind kind, const uint8_t *bytes, size_t len, uint32_t flags, wn_result *out, void *context, wn_callback callback);

/* Sends a close frame and completes when the peer's arrived or close_timeout_ms passed;
 * either way the transport is closed then. `code` 0 sends a close frame without a code. It
 * queues behind sends still pending or unwritten (it is never WN_E_BUSY beside them); a
 * send made after it is WN_E_STATE. While it waits, a message that arrives goes to a
 * pending wn_websocket_receive and is dropped otherwise; the peer's close frame is kept,
 * so a wn_websocket_receive made after the close completed still answers WN_END with its
 * code. wn_cancel(websocket, WN_OUT) ends every wait pending in the slot, a pending
 * wn_websocket_close's included: the close itself goes on (its frame stays queued or sent, the
 * transport closes when the peer's frame arrives or close_timeout_ms passes). When the peer's
 * close frame arrives first, the library answers it with a close frame of the same code and
 * no reason, and closes the transport once that is written or close_timeout_ms passed. A
 * wn_websocket_close made after a close frame was sent or received sends no second frame and
 * completes when the transport has closed. WN_E_INVALID, and nothing is sent, for a code other
 * than 0, 1000 to 1003, 1007 to 1014 and 3000 to 4999, and for a reason that is not UTF-8 or is
 * longer than 123 bytes. */
wn_status wn_websocket_close(wn_websocket *websocket, uint16_t code, const uint8_t *reason, size_t reason_len, wn_result *out, void *context, wn_callback callback);

/* Closes the transport without a close frame. */
void wn_websocket_abort(wn_websocket *websocket);
/* Closes the transport at once, as wn_websocket_abort does, except that a close under way is
 * finished in the background, within close_timeout_ms, so its close frame still reaches the
 * peer. A close under way is any close frame of ours queued or sent: wn_websocket_close's, the
 * answer to the peer's, or the one after a message too large or a broken protocol. With a
 * close_timeout_ms of 0, which bounds nothing, the free closes at once. */
void wn_websocket_free(wn_websocket *websocket);

/* ---- HTTP server ------------------------------------------------------------------------ */

typedef struct wn_server wn_server;
/* One request the server received, and the response to it. */
typedef struct wn_request wn_request;

typedef enum wn_server_event_kind {
  /* A connection was accepted. text: a string list of its local and remote addresses. */
  WN_SERVER_ACCEPTED = 1,
  /* A connection failed (accept, TLS handshake, a broken request, a timeout). text: a string list
   * of one message. A failed accept has connection 0. An end the caller asked for
   * (wn_request_abort, wn_request_fail, wn_server_drain, wn_server_close_connections,
   * wn_server_free) is not a failure and raises none. A peer that leaves in the middle of a
   * request over HTTP/1.1 raises one, beside that request's on_cancelled. */
  WN_SERVER_CONNECTION_ERROR = 2,
  /* A connection is gone; no event names it again. */
  WN_SERVER_CONNECTION_CLOSED = 3,
} wn_server_event_kind;

typedef struct wn_server_callbacks {
  void *context;
  /* A request head arrived. `request` is the callee's from here, to answer and to free. `head`
   * (the callee's too) is a string list: the method, the target as sent (origin form, or absolute
   * form), the version ("HTTP/1.1", "HTTP/2.0"), then the header list; over HTTP/2 the authority
   * is given as a host header when the request has none. `has_body` is false for a request with
   * no body at all. What is returned becomes the request's context, passed to on_cancelled.
   * The request may be answered and freed, from any thread, before on_request returns;
   * on_cancelled is then not called for it. */
  void *(*on_request)(void *context, wn_request *request, uint64_t connection, wn_buffer head, bool has_body);
  /* The peer went away (or the server closed the connection) before the response was complete:
   * called at most once per request, never after wn_request_free returned, and wn_request_free
   * waits for a call in progress. It must not call back into the request. Over HTTP/1.1 a
   * departure is noticed when the connection is read or written: while a response is idle and
   * unread bytes of the peer are waiting (an unfinished request body the handler has not read,
   * or a pipelined request), it is noticed at the next read or write. */
  void (*on_cancelled)(void *request_context);
  /* `text` is borrowed for the call. Events of one connection arrive in order. */
  void (*on_event)(void *context, wn_server_event_kind kind, uint64_t connection, const uint8_t *text, size_t text_len);
} wn_server_callbacks;

typedef struct wn_server_config {
  /* Where to listen, exactly one of: `host` and `port` (an IP literal, or a name, resolved
   * inside the call by a blocking lookup and bound at its first address; port 0 takes a free
   * one), `unix_path` (the path must not exist), or `listening_socket`, a descriptor already bound and
   * listening that the server owns from here (-1 for none). The descriptor is the library's from
   * the call on, whatever the call answers: when it fails, the descriptor is closed. */
  const uint8_t *host;
  size_t host_len;
  uint16_t port;
  const uint8_t *unix_path;
  size_t unix_path_len;
  int listening_socket;
  /* SO_REUSEPORT beside SO_REUSEADDR on a TCP listener the server binds itself. */
  bool reuse_port;
  /* Empty for plain HTTP/1.1. Otherwise TLS offering h2 and http/1.1: a string list of the
   * default identity's certificate chain (PEM) and private key (PEM), then any number of parent
   * name, chain, key triples: a handshake whose SNI name is exactly one label under a parent
   * name gets that identity. An identity whose key does not match its certificate is refused
   * (WN_E_INVALID). */
  const uint8_t *tls;
  size_t tls_len;
  /* A head larger than this is answered 431; at most this many header fields are accepted. */
  uint32_t max_head_bytes;
  uint32_t max_headers;
  /* A request body past this ends its read with WN_E_BODY_TOO_LARGE; one that declares more is
   * refused before any of it is read. 0 for `max_head_bytes`, `max_headers` or `max_body_bytes`
   * bounds nothing. */
  uint64_t max_body_bytes;
  /* A connection with no request in progress that has been silent this long is closed; 0 never. */
  uint32_t keep_alive_idle_timeout_ms;
  /* While a request head or a request body being read is incomplete and no byte arrived for
   * this long, the connection is closed (a pending body read ends with WN_E_READ_TIMEOUT);
   * 0 never. It also bounds the TLS handshake. */
  uint32_t read_inactivity_timeout_ms;
  wn_server_callbacks callbacks;
} wn_server_config;

/* Binds and starts accepting. handle: the wn_server; buffer: the bound address. Callbacks may run
 * before this returns. */
wn_status wn_server_bind(const wn_server_config *config, wn_result *out);

/* Replaces the identities (as `tls` in the configuration) for handshakes from now on; the
 * connections there are keep theirs. WN_E_STATE on a plain server; WN_E_INVALID, with the
 * identities unchanged, for a list it cannot use, an identity whose key does not match its
 * certificate included. */
wn_status wn_server_set_tls(wn_server *server, const uint8_t *tls, size_t tls_len, wn_result *out);

/* Stops accepting and closes the listening socket (unlinking nothing); completes when it is
 * closed. The connections there are go on. */
wn_status wn_server_stop_accepting(wn_server *server, wn_result *out, void *context, wn_callback callback);
/* Lets each connection finish the requests it has and then close by itself: HTTP/2
 * connections are sent GOAWAY and close when their last stream is done, HTTP/1.1 connections
 * close after the response in progress, idle ones now. A response is finished only when it
 * was written whole, whether or not its wn_request was already freed; then
 * WN_SERVER_CONNECTION_CLOSED follows. Upgraded connections and responses still streaming
 * are left alone. A connection the library closes by itself is closed in two steps: it ends
 * its write side (close_notify under TLS, then FIN), then reads and discards what the peer
 * still sends until the peer's end, until the peer has sent nothing for one second after
 * acknowledging all that was written, or for thirty seconds in all, and only then closes the
 * descriptor; WN_SERVER_CONNECTION_CLOSED follows that. So what it wrote whole is the peer's
 * whole. wn_*_abort, wn_server_close_connections and the frees close at once. */
void wn_server_drain(wn_server *server);
/* Closes every connection now, upgraded ones included; TLS connections send close_notify without
 * waiting for the peer's. */
void wn_server_close_connections(wn_server *server);
/* Completes when the listener is closed and no connection is left. */
wn_status wn_server_closed(wn_server *server, wn_result *out, void *context, wn_callback callback);
/* How many connections are open, upgraded ones included. */
uint64_t wn_server_connections(wn_server *server);
/* Stops accepting and closes every connection; no callback of the server runs after it returns
 * except on_cancelled for requests not yet freed. */
void wn_server_free(wn_server *server);

/* The next chunk of the request body: WN_OK with a non-empty buffer, or WN_END. The connection is
 * read only as far as the body is asked for. */
wn_status wn_request_read(wn_request *request, wn_result *out, void *context, wn_callback callback);

/* Answers with a whole response: `head` is a string list of the reason phrase (empty for the
 * standard one), then the header list; `body` may be empty. The library frames the body
 * (Content-Length unless given) and omits it where HTTP has none (HEAD, 204, 304). WN_OK once the
 * response is queued; whether the peer got it is not reported. WN_ERROR with WN_E_CLOSED when the
 * peer is already gone. Returns only WN_OK or WN_ERROR. */
wn_status wn_request_respond(wn_request *request, uint16_t status, const uint8_t *head, size_t head_len, const uint8_t *body, size_t body_len, wn_result *out);
/* Answers with a head whose body is written with wn_request_write and ended with
 * wn_request_finish; `body_length` is its length when known, else -1. */
wn_status wn_request_respond_stream(wn_request *request, uint16_t status, const uint8_t *head, size_t head_len, int64_t body_length, wn_result *out);
/* One chunk of a streamed response body. It completes once the chunk before it was taken by the
 * transport, so at most one chunk is queued: that lag is the backpressure. WN_ERROR with
 * WN_E_CLOSED once the peer is gone. */
wn_status wn_request_write(wn_request *request, const uint8_t *bytes, size_t len, wn_result *out, void *context, wn_callback callback);
void wn_request_finish(wn_request *request);
/* Ends a streamed response body as failed, in the order of its chunks: those already given
 * to wn_request_write are written first, then over HTTP/1.1 the connection closes without
 * the terminating chunk and over HTTP/2 the stream is reset. Like wn_request_finish it
 * returns at once and waits for nobody. On a response that is not being streamed (answered
 * whole, finished, or not answered) it does nothing. */
void wn_request_fail(wn_request *request);

/* Answers 101 to a WebSocket handshake (the library adds Upgrade, Connection and
 * Sec-WebSocket-Accept; `headers` is a header list to add, a Sec-WebSocket-Protocol among them)
 * and takes the connection over. handle: the wn_websocket. WN_E_STATE when the request is not a
 * WebSocket handshake over HTTP/1.1 or was answered. A WebSocket handshake is a GET over
 * HTTP/1.1 with Upgrade: websocket, Connection: upgrade, Sec-WebSocket-Version: 13 and a
 * Sec-WebSocket-Key. */
wn_status wn_request_upgrade(wn_request *request, const uint8_t *headers, size_t headers_len, const wn_websocket_config *config, wn_result *out);

/* Ends the request without completing a response: over HTTP/1.1 the connection closes, over
 * HTTP/2 the stream is reset. After a complete response it does nothing. */
void wn_request_abort(wn_request *request);
/* Aborts a request that was not answered completely. An unread request body is the library's to
 * drain or to close over. */
void wn_request_free(wn_request *request);

/* ---- Byte streams ----------------------------------------------------------------------- */

/* A connected TCP, TLS or Unix stream socket. */
typedef struct wn_stream wn_stream;
typedef struct wn_listener wn_listener;

typedef struct wn_connect_options {
  /* Exactly one of `host` and `port` (an IP literal, or a name the runtime resolves),
   * `unix_path`, or `connected_socket`. */
  const uint8_t *host;
  size_t host_len;
  uint16_t port;
  const uint8_t *unix_path;
  size_t unix_path_len;
  /* Instead of `host` or `unix_path`: a stream socket descriptor the caller already connected
   * (TCP or Unix), with whatever socket options it set, owned from here; -1 for none. TLS,
   * when asked for, runs over it; `connect_timeout_ms` then bounds only the handshake and
   * `no_delay` is not applied. The descriptor is the library's from the call on, whatever the
   * call answers: when it fails, the descriptor is closed. */
  int connected_socket;
  /* A bound on resolving, connecting and the TLS handshake together; 0 for none. */
  uint32_t connect_timeout_ms;
  bool no_delay;
  /* TLS over the connection: the name to verify and to send as SNI (empty with
   * WN_TRUST_ANYONE: none is sent), the trust (NULL: WN_TRUST_SYSTEM) and a string list of ALPN
   * protocols to offer (empty: none). */
  bool tls;
  const uint8_t *server_name;
  size_t server_name_len;
  const wn_trust *trust;
  const uint8_t *alpn;
  size_t alpn_len;
} wn_connect_options;

/* Starts connecting. handle: the wn_stream, on which wn_stream_opened says how it went. */
wn_status wn_stream_connect(const wn_connect_options *options, wn_result *out);
/* Completes when the stream is connected and, with TLS, the handshake is done. buffer: a string
 * list of the local address, the remote address and the ALPN protocol agreed (empty for none). */
wn_status wn_stream_opened(wn_stream *stream, wn_result *out, void *context, wn_callback callback);
/* Up to `max` bytes: WN_OK with a non-empty buffer, or WN_END once the peer finished writing (a
 * TLS peer by close_notify; without it the read ends with WN_E_UNCLEAN_CLOSE). The socket is read
 * only to answer this call. `wn_stream_read` returns at most 1 MiB however large `max` is; what
 * it offers the socket is `max` up to that ceiling. */
wn_status wn_stream_read(wn_stream *stream, size_t max, wn_result *out, void *context, wn_callback callback);
/* Writes all of `bytes`; completes when the socket has taken them. The one operation that
 * cannot be probed, since a probe could not take back a prefix it wrote: with a NULL callback
 * it is WN_ERROR, WN_E_INVALID, and nothing is written. With a callback it still answers in
 * place when the socket takes everything at once, and otherwise copies only the rest. */
wn_status wn_stream_write(wn_stream *stream, const uint8_t *bytes, size_t len, wn_result *out, void *context, wn_callback callback);
/* Finishes the write side (close_notify over TLS, then FIN); reads go on. */
wn_status wn_stream_finish(wn_stream *stream, wn_result *out, void *context, wn_callback callback);
void wn_stream_abort(wn_stream *stream);
void wn_stream_free(wn_stream *stream);

typedef struct wn_listen_options {
  /* As the server's: `host` and `port`, `unix_path`, or `listening_socket` (a descriptor already
   * bound and listening, with whatever socket options the caller set, owned from here: the
   * library's from the call on, whatever the call answers, and closed when it fails). */
  const uint8_t *host;
  size_t host_len;
  uint16_t port;
  const uint8_t *unix_path;
  size_t unix_path_len;
  int listening_socket;
  bool reuse_port;
  /* TCP_NODELAY on accepted TCP streams. */
  bool no_delay;
} wn_listen_options;

/* handle: the wn_listener; buffer: the bound address. */
wn_status wn_listener_bind(const wn_listen_options *options, wn_result *out);
/* The next connection. handle: its wn_stream, open; buffer: a string list of its local and remote
 * addresses. */
wn_status wn_listener_accept(wn_listener *listener, wn_result *out, void *context, wn_callback callback);
/* Closes the listening socket. */
void wn_listener_abort(wn_listener *listener);
void wn_listener_free(wn_listener *listener);

/* ---- UDP -------------------------------------------------------------------------------- */

/* A UDP socket connected to one peer. */
typedef struct wn_udp wn_udp;

/* Binds a free local port and connects to `host` (an IP literal) and `port`. handle: the wn_udp;
 * buffer: the local address. */
wn_status wn_udp_connect(const uint8_t *host, size_t host_len, uint16_t port, wn_result *out);
/* Sends one datagram; completes when the socket has taken it. */
wn_status wn_udp_send(wn_udp *udp, const uint8_t *bytes, size_t len, wn_result *out, void *context, wn_callback callback);
/* The next datagram, truncated to `max` bytes. */
wn_status wn_udp_receive(wn_udp *udp, size_t max, wn_result *out, void *context, wn_callback callback);
void wn_udp_abort(wn_udp *udp);
void wn_udp_free(wn_udp *udp);

#ifdef __cplusplus
}
#endif

#endif
