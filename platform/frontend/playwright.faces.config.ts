import { defineConfig } from '@playwright/test';
import graphConfig from './playwright.graph.config';

export default defineConfig({ ...graphConfig, testMatch: 'faces.spec.ts' });
