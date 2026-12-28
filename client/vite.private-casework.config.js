import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({root:'private-casework',base:'/casework-assets/',publicDir:false,plugins:[react()],build:{outDir:'../dist-private-casework',emptyOutDir:true,manifest:true}});
