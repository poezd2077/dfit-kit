import {defineConfig} from '@playwright/test';
import graphConfig from './playwright.graph.config';
export default defineConfig({...graphConfig,testMatch:/(agent-tools|platform-admin)\.spec\.ts/});
