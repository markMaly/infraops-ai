import type { Meta, StoryObj } from "@storybook/react";
import { IncidentIntelligence } from "../features/incidents/IncidentIntelligence";

const meta: Meta<typeof IncidentIntelligence> = {
  title: "Console/IncidentIntelligence",
  component: IncidentIntelligence,
};

export default meta;
export const Advisory: StoryObj<typeof IncidentIntelligence> = {};
