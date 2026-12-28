import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({root:'preview',base:'/preview-assets/',publicDir:false,plugins:[react()],build:{outDir:'../dist-preview',emptyOutDir:true,manifest:true}});
