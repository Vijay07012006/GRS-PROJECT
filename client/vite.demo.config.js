import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({root:'public-demo',publicDir:'../public',plugins:[react()],build:{outDir:'../dist-demo',emptyOutDir:true}});
