package service

import (
	"testing"
)

func TestAppendDependencyCheckSummary(t *testing.T) {
	report := &DependencyDiagnosticsReport{}
	appendDependencyCheck(report, DependencyCheck{Core:"openvpn",Kind:"daemon",Name:"openvpn",Required:true,Available:true})
	appendDependencyCheck(report, DependencyCheck{Core:"openvpn",Kind:"kernel_module",Name:"tun",Required:true,Available:false})
	appendDependencyCheck(report, DependencyCheck{Core:"awg",Kind:"kernel_module",Name:"amneziawg",Required:false,Available:false})
	if report.Summary.Checked != 3 || report.Summary.Available != 1 || report.Summary.Missing != 1 || report.Summary.Optional != 1 {
		t.Fatalf("unexpected summary: %+v", report.Summary)
	}
}

func TestDependencyCatalogHasUniqueCoreNames(t *testing.T) {
	seen := map[string]bool{}
	for _, spec := range coreCatalog {
		if spec.name == "" { t.Fatal("catalog core name is empty") }
		if seen[spec.name] { t.Fatalf("duplicate core catalog entry %q", spec.name) }
		seen[spec.name] = true
	}
}

 
func TestDependencyFeaturesForSpec(t *testing.T) {
	spec := &coreSpec{feats: []string{
		featPppd, featPptpCtrl, featAccel, featStrongswan,
		featKernelMods, featAmneziawg, featPppd,
	}}
	got := dependencyFeaturesForSpec(spec)
	want := []string{featPppd, featAccel, featStrongswan, featAmneziawg}
	if len(got) != len(want) {
		t.Fatalf("features = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("features = %v, want %v", got, want)
		}
	}
	if got := dependencyFeaturesForSpec(nil); got != nil {
		t.Fatalf("nil spec features = %v, want nil", got)
	}
}

func TestDependencyFeatureChecksAreRequired(t *testing.T) {
	report := &DependencyDiagnosticsReport{}
	appendDependencyCheck(report, DependencyCheck{
		Core: "l2tp", Kind: "provisioning_feature", Name: featPppd,
		Required: true, Available: false, Severity: "critical",
	})
	if report.Summary.Checked != 1 || report.Summary.Missing != 1 || report.Summary.Optional != 0 {
		t.Fatalf("unexpected feature dependency summary: %+v", report.Summary)
	}
}
