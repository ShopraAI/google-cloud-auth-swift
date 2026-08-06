import AsyncHTTPClient
import Foundation
import NIO
import NIOFoundationCompat

public actor GoogleCloudSDKProvider: Provider {

  let url: String
  let credentials: Credentials
  private var httpClient: HTTPClient?

  public init(credentials: Credentials) {
    self.init(url: "https://oauth2.googleapis.com/token", credentials: credentials)
  }

  public init?() throws {
    guard let home = ProcessInfo.processInfo.environment["HOME"] else {
      return nil
    }
    let credentialsPath = home + "/.config/gcloud/application_default_credentials.json"
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: credentialsPath)) else {
      return nil
    }
    let credentials = try JSONDecoder().decode(Credentials.self, from: data)
    self.init(credentials: credentials)
  }

  init(url: String, credentials: Credentials) {
    self.url = url
    self.credentials = credentials
  }

  public enum CreateSessionError: Error {

    /// The token endpoint returned a non-2xx status. `debugDescription` carries the response body.
    case unsuccessfulStatusCode(UInt, debugDescription: String)

    /// Google requires an interactive re-authentication before these credentials can be used again.
    ///
    /// Raised when the token endpoint reports `invalid_rapt`. Organizations with Google Cloud
    /// session control enabled require user credentials to be re-proved on a schedule, and a
    /// `refresh_token` grant cannot satisfy that challenge — only an interactive login can.
    ///
    /// The remedy is named in this error's `description`, because that is what reaches the log.
    case reauthRequired(debugDescription: String)
  }

  /// Creates a session by exchanging the Cloud SDK's stored refresh token for an access token.
  ///
  /// - Note: `scopes` is ignored. Application Default Credentials written by
  ///   `gcloud auth application-default login` carry the scopes granted at login time, and a
  ///   `refresh_token` grant cannot narrow them per request. Use `ServiceAccountProvider` or
  ///   `ServiceAccountImpersonationProvider` when per-call scoping matters.
  public nonisolated func createSession(scopes: [Scope], eventLoopGroup: EventLoopGroup)
    async throws -> Session
  {
    let httpClient = try await getHTTPClient(eventLoopGroup: eventLoopGroup)

    // Credentials go in a form-encoded body rather than the query string: a URL is recorded by
    // proxies, access logs and error reporters, and these parameters include a client secret and a
    // refresh token.
    var request = HTTPClientRequest(url: url)
    request.method = .POST
    request.headers.add(name: "Content-Type", value: "application/x-www-form-urlencoded")
    request.body = .bytes(
      ByteBuffer(
        string: Self.formURLEncoded([
          ("client_id", credentials.clientID),
          ("client_secret", credentials.clientSecret),
          ("grant_type", "refresh_token"),
          ("refresh_token", credentials.refreshToken),
        ])))

    let response = try await httpClient.execute(request, timeout: .seconds(10))
    let body = try await response.body.collect(upTo: 1024 * 100)  // 100 KB

    guard (200..<300).contains(response.status.code) else {
      let debugDescription = String(buffer: body)

      // Decode the OAuth error body before failing. Without this the subsequent `Token` decode
      // fails on a missing `access_token` and reports a `DecodingError`, discarding a body that
      // names both the cause and its remedy.
      if let errorResponse = try? JSONDecoder().decode(ErrorResponse.self, from: body),
        errorResponse.isReauthRequired
      {
        throw CreateSessionError.reauthRequired(debugDescription: debugDescription)
      }
      throw CreateSessionError.unsuccessfulStatusCode(
        response.status.code, debugDescription: debugDescription)
    }

    let token = try JSONDecoder().decode(Token.self, from: body)
    return Session(
      accessToken: token.accessToken,
      expiration: .absolute(Date().addingTimeInterval(TimeInterval(token.expiresIn)))
    )
  }

  /// Percent-encodes `pairs` as an `application/x-www-form-urlencoded` body.
  ///
  /// Everything outside RFC 3986's unreserved set is escaped, so values containing `/`, `+` or `=`
  /// — all of which occur in Google refresh tokens — survive the round trip intact.
  static func formURLEncoded(_ pairs: [(String, String)]) -> String {
    var unreserved = CharacterSet.alphanumerics
    unreserved.insert(charactersIn: "-._~")
    return
      pairs
      .map { key, value in
        let key = key.addingPercentEncoding(withAllowedCharacters: unreserved) ?? key
        let value = value.addingPercentEncoding(withAllowedCharacters: unreserved) ?? value
        return "\(key)=\(value)"
      }
      .joined(separator: "&")
  }

  private func getHTTPClient(eventLoopGroup: EventLoopGroup) async throws -> HTTPClient {
    if let httpClient {
      return httpClient
    }

    let client = HTTPClient(eventLoopGroupProvider: .shared(eventLoopGroup))
    self.httpClient = client
    return client
  }

  public nonisolated func shutdown() async throws {
    try await httpClient?.shutdown()
  }
}

extension GoogleCloudSDKProvider.CreateSessionError: CustomStringConvertible {

  /// The remedy has to be legible where it is actually seen. `withRetryableTask` and the Google
  /// Cloud client libraries log errors with `"\(error)"`, so the instruction goes here rather than
  /// in a `LocalizedError` that nothing on this path consults.
  public var description: String {
    switch self {
    case .unsuccessfulStatusCode(let code, let debugDescription):
      return """
        Token endpoint returned HTTP \(code): \(debugDescription)
        """
    case .reauthRequired(let debugDescription):
      return """
        Google requires re-authentication before these Application Default Credentials can be \
        used again (invalid_rapt). This is a credential lifetime issue, not a code or network \
        fault, and retrying will not clear it.

        Run: gcloud auth application-default login

        Response was: \(debugDescription)
        """
    }
  }
}
