import {defineConfig} from 'vitest/config';

// The unit tests run without the federation plugin: they import the sources directly.
export default defineConfig({
    test: {
        environment: 'jsdom',
        include: ['src/javascript/**/*.test.{js,jsx}'],
        setupFiles: ['src/javascript/test/setup.js'],
        restoreMocks: true,
        coverage: {
            provider: 'v8',
            include: ['src/javascript/**/*.{js,jsx}'],
            exclude: ['src/javascript/**/*.test.{js,jsx}', 'src/javascript/test/**'],
            reporter: ['text-summary', 'lcov'],
            reportsDirectory: 'coverage',
            thresholds: {
                lines: 80,
                branches: 80,
                functions: 80,
                statements: 80
            }
        }
    }
});
