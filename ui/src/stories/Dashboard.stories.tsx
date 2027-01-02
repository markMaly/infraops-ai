import type { Meta, StoryObj } from "@storybook/react";
import { Dashboard } from "../features/dashboard/Dashboard";

const meta: Meta<typeof Dashboard> = {
  title: "Console/Dashboard",
  component: Dashboard,
};

export default meta;
export const Overview: StoryObj<typeof Dashboard> = {};
