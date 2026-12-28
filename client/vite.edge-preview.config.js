import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';
// The edge server must authorize the exact manifest from this separate output.
// B1 reserves the same external asset URL namespace; do not serve dist-preview.
export default defineConfig({root:'edge-preview',base:'/preview-assets/',publicDir:false,plugins:[react()],build:{outDir:'../dist-edge-preview',emptyOutDir:true,manifest:true}});
