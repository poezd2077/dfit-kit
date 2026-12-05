import {defineConfig} from '@playwright/test';
import graphConfig from './playwright.graph.config';
export default defineConfig({...graphConfig,testMatch:/(platform-admin|models|model-management|evaluation)\.spec\.ts/});
