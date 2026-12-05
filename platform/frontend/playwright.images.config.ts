import {defineConfig} from '@playwright/test';
import graphConfig from './playwright.graph.config';
export default defineConfig({...graphConfig,testMatch:'images.spec.ts'});
