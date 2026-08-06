import Foundation

extension GoogleCloudSDKProvider {

  /// An OAuth 2.0 error response, as returned by Google's token endpoint on a 4xx.
  ///
  /// See RFC 6749 §5.2. Google additionally sends `error_subtype`, which is how a reauth
  /// requirement is distinguished from the other `invalid_grant` causes.
  struct ErrorResponse {

    let error: String
    let errorDescription: String?
    let errorSubtype: String?

    /// `true` when Google is asking for a ReAuth Proof Token (RAPT).
    ///
    /// Organizations with Google Cloud session control enabled require user credentials to be
    /// re-proved through an *interactive* challenge on a schedule. A `refresh_token` grant cannot
    /// satisfy that, so this is fatal until the developer re-authenticates.
    var isReauthRequired: Bool {
      errorSubtype == "invalid_rapt"
        || errorDescription?.contains("invalid_rapt") == true
    }
  }
}

extension GoogleCloudSDKProvider.ErrorResponse: Decodable {

  enum CodingKeys: String, CodingKey {
    case error
    case errorDescription = "error_description"
    case errorSubtype = "error_subtype"
  }
}
