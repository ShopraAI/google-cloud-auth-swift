import Foundation
import NIO
import NIOHTTP1
import Synchronization
import Testing

@testable import GoogleCloudAuth

@Suite struct GoogleCloudSDKProviderTests {

  private static var hasConfiguredGoogleCloudSDKLocally: Bool {
    guard let home = ProcessInfo.processInfo.environment["HOME"] else {
      return false
    }
    let credentialsPath = home + "/.config/gcloud/application_default_credentials.json"
    return FileManager.default.fileExists(atPath: credentialsPath)
  }

  @Test(.enabled(if: GoogleCloudSDKProviderTests.hasConfiguredGoogleCloudSDKLocally))
  func createSessionProduction() async throws {
    let eventLoopGroup = MultiThreadedEventLoopGroup(numberOfThreads: 1)

    // Create provider
    let provider = try #require(try GoogleCloudSDKProvider())

    // Create session
    let session = try await provider.createSession(
      scopes: ["https://www.googleapis.com/auth/cloud-platform"], eventLoopGroup: eventLoopGroup)
    #expect(!session.isExpired)
    #expect(!session.accessToken.isEmpty)

    // Cleanup
    try await provider.shutdown()
  }

  @Test func createSessionShouldHandleMultipleRequests() async throws {
    let server = try await MockTokenServer.start()
    let provider = GoogleCloudSDKProvider(url: server.url, credentials: mockCredentials)

    let session1 = try await provider.createSession(
      scopes: ["https://www.googleapis.com/auth/cloud-platform"],
      eventLoopGroup: server.eventLoopGroup)
    #expect(session1.accessToken == "mocked-1")
    #expect(!session1.isExpired)

    let session2 = try await provider.createSession(
      scopes: ["https://www.googleapis.com/auth/cloud-platform"],
      eventLoopGroup: server.eventLoopGroup)
    #expect(session2.accessToken == "mocked-2")
    #expect(!session2.isExpired)

    try await provider.shutdown()
    try await server.stop()
    // if HTTP client wasn't reused, this will cause a assertion from the AsyncHTTPClient
  }

  // MARK: - Request shape

  /// Credentials must travel in a form-encoded body, never the query string — a URL is recorded by
  /// proxies, access logs and error reporters, and these parameters include a client secret and a
  /// refresh token.
  @Test func createSessionSendsCredentialsInAFormEncodedBody() async throws {
    let server = try await MockTokenServer.start()
    let provider = GoogleCloudSDKProvider(url: server.url, credentials: mockCredentials)

    _ = try await provider.createSession(scopes: [], eventLoopGroup: server.eventLoopGroup)
    let request = try #require(server.lastRequest)

    #expect(request.method == .POST)
    #expect(request.headers.first(name: "Content-Type") == "application/x-www-form-urlencoded")
    #expect(!request.uri.contains("client_secret"))
    #expect(!request.uri.contains("refresh_token"))
    #expect(request.body.contains("grant_type=refresh_token"))
    #expect(request.body.contains("client_id=client-id"))
    #expect(request.body.contains("client_secret=client-secret"))

    try await provider.shutdown()
    try await server.stop()
  }

  /// Google refresh tokens contain `/`, `+` and `=`. All must survive percent-encoding, or the
  /// grant is silently rejected with a confusing `invalid_grant`.
  @Test func formEncodingEscapesReservedCharacters() {
    let encoded = GoogleCloudSDKProvider.formURLEncoded([
      ("refresh_token", "1//abc+def=ghi&jkl"),
      ("plain", "AZaz09-._~"),
    ])

    #expect(encoded == "refresh_token=1%2F%2Fabc%2Bdef%3Dghi%26jkl&plain=AZaz09-._~")
  }

  // MARK: - Error handling

  /// The regression this suite exists for. A 400 used to fall straight through to the `Token`
  /// decode and surface as `DecodingError.keyNotFound("access_token")`, discarding a body that
  /// named both the cause and its remedy.
  @Test func reauthRequiredIsReportedAsSuchRatherThanADecodingError() async throws {
    let server = try await MockTokenServer.start(
      status: .badRequest,
      response: """
        {
          "error": "invalid_grant",
          "error_description": "reauth related error (invalid_rapt)",
          "error_subtype": "invalid_rapt"
        }
        """)
    let provider = GoogleCloudSDKProvider(url: server.url, credentials: mockCredentials)

    let error = await #expect(throws: GoogleCloudSDKProvider.CreateSessionError.self) {
      try await provider.createSession(scopes: [], eventLoopGroup: server.eventLoopGroup)
    }
    guard case .reauthRequired = try #require(error) else {
      Issue.record("Expected .reauthRequired, got \(String(describing: error))")
      return
    }
    // The remedy must reach the log, which is reached via string interpolation.
    #expect("\(try #require(error))".contains("gcloud auth application-default login"))

    try await provider.shutdown()
    try await server.stop()
  }

  /// A non-reauth `invalid_grant` (revoked or deleted credentials) is still a typed error carrying
  /// the body — just not one that claims re-login will help.
  @Test func genericInvalidGrantReportsTheStatusAndBody() async throws {
    let server = try await MockTokenServer.start(
      status: .badRequest,
      response: """
        {"error": "invalid_grant", "error_description": "Token has been expired or revoked."}
        """)
    let provider = GoogleCloudSDKProvider(url: server.url, credentials: mockCredentials)

    let error = await #expect(throws: GoogleCloudSDKProvider.CreateSessionError.self) {
      try await provider.createSession(scopes: [], eventLoopGroup: server.eventLoopGroup)
    }
    guard case .unsuccessfulStatusCode(let code, let debugDescription) = try #require(error) else {
      Issue.record("Expected .unsuccessfulStatusCode, got \(String(describing: error))")
      return
    }
    #expect(code == 400)
    #expect(debugDescription.contains("expired or revoked"))
    #expect(!"\(try #require(error))".contains("gcloud auth application-default login"))

    try await provider.shutdown()
    try await server.stop()
  }

  /// A 5xx with an HTML error page must not produce a `DecodingError` either.
  @Test func nonJSONErrorBodyStillProducesATypedError() async throws {
    let server = try await MockTokenServer.start(
      status: .internalServerError, response: "<html><body>Server Error</body></html>")
    let provider = GoogleCloudSDKProvider(url: server.url, credentials: mockCredentials)

    let error = await #expect(throws: GoogleCloudSDKProvider.CreateSessionError.self) {
      try await provider.createSession(scopes: [], eventLoopGroup: server.eventLoopGroup)
    }
    guard case .unsuccessfulStatusCode(let code, let debugDescription) = try #require(error) else {
      Issue.record("Expected .unsuccessfulStatusCode, got \(String(describing: error))")
      return
    }
    #expect(code == 500)
    #expect(debugDescription.contains("Server Error"))

    try await provider.shutdown()
    try await server.stop()
  }

  /// A 200 whose body genuinely lacks `access_token` is the one case where a decoding failure is
  /// the honest answer — there is no error body to report instead.
  @Test func malformedSuccessBodyStillThrows() async throws {
    let server = try await MockTokenServer.start(response: #"{"unexpected": true}"#)
    let provider = GoogleCloudSDKProvider(url: server.url, credentials: mockCredentials)

    await #expect(throws: DecodingError.self) {
      try await provider.createSession(scopes: [], eventLoopGroup: server.eventLoopGroup)
    }

    try await provider.shutdown()
    try await server.stop()
  }

  // MARK: - Fixtures

  private let mockCredentials = GoogleCloudSDKProvider.Credentials(
    clientID: "client-id", clientSecret: "client-secret", refreshToken: "refresh-token",
    tokenType: "Bearer")
}

/// A local HTTP server that answers the token endpoint with a canned status and body, and records
/// the request it received so tests can assert on the wire format.
private final class MockTokenServer: Sendable {

  struct RecordedRequest: Sendable {
    let method: HTTPMethod
    let uri: String
    let headers: HTTPHeaders
    let body: String
  }

  /// `Mutex` is non-copyable, so it cannot be passed between the channel handler and the server.
  /// A reference type carries it instead.
  final class Recorder: Sendable {
    private let storage = Mutex<RecordedRequest?>(nil)
    func record(_ request: RecordedRequest) { storage.withLock { $0 = request } }
    var last: RecordedRequest? { storage.withLock { $0 } }
  }

  let eventLoopGroup: EventLoopGroup
  let url: String
  private let channel: any Channel
  private let recorder: Recorder

  var lastRequest: RecordedRequest? { recorder.last }

  private init(
    eventLoopGroup: EventLoopGroup, url: String, channel: any Channel, recorder: Recorder
  ) {
    self.eventLoopGroup = eventLoopGroup
    self.url = url
    self.channel = channel
    self.recorder = recorder
  }

  func stop() async throws {
    try await channel.close()
  }

  /// - Parameters:
  ///   - status: Status to answer with.
  ///   - response: Body to answer with. `#requestCounter` is replaced by the connection count, so
  ///     successive calls can be told apart.
  static func start(
    status: HTTPResponseStatus = .ok,
    response: String = """
    {
        "access_token": "mocked-#requestCounter",
        "expires_in": 3600
    }
    """
  ) async throws -> MockTokenServer {

    let recorder = Recorder()

    final class HTTPHandler: ChannelInboundHandler {

      typealias InboundIn = HTTPServerRequestPart

      let status: HTTPResponseStatus
      let response: String
      let recorder: Recorder

      private var head: HTTPRequestHead?
      private var body = ByteBuffer()

      init(status: HTTPResponseStatus, response: String, recorder: Recorder) {
        self.status = status
        self.response = response
        self.recorder = recorder
      }

      func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let reqPart = unwrapInboundIn(data)
        let channel = context.channel

        switch reqPart {
        case .head(let head):
          self.head = head
        case .body(var buffer):
          body.writeBuffer(&buffer)
        case .end:
          if let head {
            recorder.record(
              RecordedRequest(
                method: head.method, uri: head.uri, headers: head.headers,
                body: String(buffer: body)))
          }

          var responseHead = HTTPResponseHead(version: .http1_1, status: status)
          responseHead.headers.add(name: "Content-Type", value: "application/json")
          _ = channel.write(HTTPServerResponsePart.head(responseHead))
          var outputBuffer = channel.allocator.buffer(capacity: response.utf8.count)
          outputBuffer.writeString(response)
          _ = channel.write(HTTPServerResponsePart.body(.byteBuffer(outputBuffer)))
          channel.writeAndFlush(HTTPServerResponsePart.end(nil)).whenComplete { _ in
            channel.close(promise: nil)
          }
        }
      }
    }

    nonisolated(unsafe) var requestCounter = 0

    let host = "127.0.0.1"
    let eventLoopGroup = MultiThreadedEventLoopGroup(numberOfThreads: 1)
    let bootstrap = ServerBootstrap(group: eventLoopGroup)
      .serverChannelOption(ChannelOptions.backlog, value: 256)
      .serverChannelOption(
        ChannelOptions.socket(SocketOptionLevel(SOL_SOCKET), SO_REUSEADDR), value: 1
      )
      .childChannelInitializer { channel in
        channel.pipeline.configureHTTPServerPipeline().flatMap { _ in
          requestCounter += 1
          return channel.pipeline.addHandler(
            HTTPHandler(
              status: status,
              response: response.replacingOccurrences(
                of: "#requestCounter", with: "\(requestCounter)"),
              recorder: recorder
            ))
        }
      }
      .childChannelOption(ChannelOptions.socket(IPPROTO_TCP, TCP_NODELAY), value: 1)
      .childChannelOption(
        ChannelOptions.socket(SocketOptionLevel(SOL_SOCKET), SO_REUSEADDR), value: 1
      )
      .childChannelOption(ChannelOptions.maxMessagesPerRead, value: 1)

    // Bind to an ephemeral port rather than guessing one, so concurrent suites cannot collide.
    let channel = try await bootstrap.bind(host: host, port: 0).get()
    let port = try #require(channel.localAddress?.port)

    return MockTokenServer(
      eventLoopGroup: eventLoopGroup, url: "http://\(host):\(port)/token", channel: channel,
      recorder: recorder)
  }
}
