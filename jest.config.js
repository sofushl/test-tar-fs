export default {
    testEnvironment: 'node',
    testMatch: ['**/test/**/*.test.js'],
    transform: {},
    // Above the 5 s hang timer in test/helpers.js, so a hang reports as "extraction hung".
    testTimeout: 30000,
}
