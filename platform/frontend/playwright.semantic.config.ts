import {defineConfig} from '@playwright/test';
import graphConfig from './playwright.graph.config';
export default defineConfig({...graphConfig,testMatch:['semantic.spec.ts','jobs.spec.ts']});
