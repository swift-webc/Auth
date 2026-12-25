import TestFlows

@main
enum AuthenticationTestFlowsMain {
    static func main() async {
        await TestFlowCLI.run(AuthenticationFlowSuite.suite)
    }
}
