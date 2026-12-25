import TestFlows

enum AuthenticationFlowSuite {
    static let suite = TestSuite("authentication", title: "Auth", tests: [
        authorizationFlow,
        sessionLifetimeFlow,
        capabilityFlow,
        identityIdentifierFlow,
        stringIdentifierFlow,
        authenticationContextFlow,
        passwordFlow,
        accessTokenFlow,
        accessTokenConstraintsFlow,
        serverAccessTokenProtectionFlow,
        mldsaAccessTokenFlow,
        sessionSecretFlow,
        factorFlow,
    ])
}
