import { AttackChainAndSampleSection } from './components/AttackChainAndSampleSection';
import { ExecutiveSummarySection } from './components/ExecutiveSummarySection';
import { HeroSection } from './components/HeroSection';
import { KevDashboardSection } from './components/KevDashboardSection';
import { MitreAndIocSection } from './components/MitreAndIocSection';
import { OpenItemsFooterSection } from './components/OpenItemsFooterSection';
import { SectionDivider } from './components/SectionDivider';
import { ThreatTagSection } from './components/ThreatTagSection';
import { TimelineRiskSourcesSection } from './components/TimelineRiskSourcesSection';
import { TopNav } from './components/TopNav';

export default function App() {
  return (
    <div className="min-h-screen bg-[#0c0c0e] text-[#ededef]">
      <TopNav />
      <div className="relative mx-auto max-w-[1440px] border-x border-white/10">
        {/* Subtle vertical dotted side rails on wide viewports matching screenshot architectural frame */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 left-0 hidden w-4 border-r border-white/10 dotted-rail xl:block"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 right-0 hidden w-4 border-l border-white/10 dotted-rail xl:block"
        />

        <main>
          <HeroSection />
          <SectionDivider label="Executive summary · since 2023" />
          <ExecutiveSummarySection />
          <AttackChainAndSampleSection />
          <MitreAndIocSection />
          <KevDashboardSection />
          <TimelineRiskSourcesSection />
          <ThreatTagSection />
          <OpenItemsFooterSection />
        </main>
      </div>
    </div>
  );
}
