import {defineConfig} from 'vite';
import jahiaFederationPlugin from '@jahia/vite-federation-plugin';
import sbom from 'rollup-plugin-sbom';

// The administration screen is a Module Federation remote that app-shell 4.1 loads.
export default defineConfig({
    build: {
        outDir: 'src/main/resources/javascript/apps',
        emptyOutDir: true
    },
    plugins: [
        jahiaFederationPlugin({
            exposes: {
                './init': './src/javascript/init.js'
            }
        }),
        sbom({
            specVersion: '1.4',
            rootComponentType: 'library',
            outDir: 'bom'
        })
    ]
});
