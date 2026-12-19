package service

import (
	"context"
	"time"

	"github.com/mhsanaei/3x-ui/v2/backend"
)

type DependencyCheck struct {
	Core       string `json:"core"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Required   bool   `json:"required"`
	Available  bool   `json:"available"`
	Severity   string `json:"severity"`
	Detail     string `json:"detail"`
}

type DependencyDiagnosticsSummary struct {
	Checked    int `json:"checked"`
	Available  int `json:"available"`
	Missing    int `json:"missing"`
	Optional   int `json:"optional"`
}

type DependencyDiagnosticsReport struct {
	GeneratedAtUTC time.Time `json:"generatedAtUtc"`
	Status         string `json:"status"`
	Summary        DependencyDiagnosticsSummary `json:"summary"`
	Checks         []DependencyCheck `json:"checks"`
	Notes          []string `json:"notes"`
}

// DependencyDiagnosticsService inspects catalog-declared daemon and kernel
// prerequisites. All probes are read-only; modprobe is invoked only with -nq
// (dry-run) through moduleAvailable.
type DependencyDiagnosticsService struct{}

func (DependencyDiagnosticsService) Run(ctx context.Context) (*DependencyDiagnosticsReport, error) {
	if err := ctx.Err(); err != nil { return nil, err }
	now := time.Now().UTC()
	states := (&CoreService{}).GetCoresStatus()
	report := &DependencyDiagnosticsReport{
		GeneratedAtUTC: now,
		Status: "healthy",
		Checks: make([]DependencyCheck, 0, len(states)*4),
		Notes: []string{
			"Checks use the built-in core catalog and evaluate declared daemons, kernel modules and independently observable provisioning features.",
			"Provisioning features already represented by daemon or kernel-module checks are not duplicated; kernelmods is represented by its required module checks.",
			"Optional modules are informational and do not mark a core as failed.",
			"This inspection does not validate package versions, service-manager units, remote reachability or protocol handshakes.",
		},
	}
	for _, name := range globalModules {
		if err := ctx.Err(); err != nil { return nil, err }
		available := moduleAvailable(name)
		check := DependencyCheck{Core:"global", Kind:"kernel_module", Name:name, Required:true, Available:available}
		if available {
			check.Severity = "ok"
			check.Detail = "Global kernel prerequisite is loaded, built in, or resolvable by modprobe dry-run."
		} else {
			check.Severity = "critical"
			check.Detail = "Global kernel prerequisite is unavailable according to the read-only module probe."
		}
		appendDependencyCheck(report, check)
	}
	for _, state := range states {
		if err := ctx.Err(); err != nil { return nil, err }
		spec := coreSpecFor(state.Name)
		if spec == nil || state.State == CoreNotInstalled { continue }
		if spec.builtin {
			report.Summary.Checked++
			report.Summary.Available++
			report.Checks = append(report.Checks, DependencyCheck{
				Core: state.Name, Kind: "builtin", Name: "panel-integrated", Required: true,
				Available: true, Severity: "ok", Detail: "This core is provided by the Stargate panel process.",
			})
			continue
		}
		for _, name := range spec.daemons {
			if err := ctx.Err(); err != nil { return nil, err }
			available := daemonInstalled(name)
			check := DependencyCheck{Core:state.Name, Kind:"daemon", Name:name, Required:true, Available:available}
			if available {
				check.Severity = "ok"
				check.Detail = "Daemon binary is available in PATH or the panel bundle."
			} else {
				check.Severity = "critical"
				check.Detail = "Required daemon binary was not found in PATH or the panel bundle."
			}
			appendDependencyCheck(report, check)
		}
		for _, name := range spec.modules {
			if err := ctx.Err(); err != nil { return nil, err }
			available := moduleAvailable(name)
			check := DependencyCheck{Core:state.Name, Kind:"kernel_module", Name:name, Required:true, Available:available}
			if available {
				check.Severity = "ok"
				check.Detail = "Required kernel module is loaded, built in, or resolvable by modprobe dry-run."
			} else {
				check.Severity = "critical"
				check.Detail = "Required kernel module is neither loaded, built in, nor resolvable by modprobe dry-run."
			}
			appendDependencyCheck(report, check)
		}
		for _, name := range spec.optModules {
			if err := ctx.Err(); err != nil { return nil, err }
			available := moduleAvailable(name)
			check := DependencyCheck{Core:state.Name, Kind:"kernel_module", Name:name, Required:false, Available:available}
			if available {
				check.Severity = "ok"
				check.Detail = "Optional kernel module is available."
			} else {
				check.Severity = "info"
				check.Detail = "Optional kernel module is unavailable; this alone does not block core readiness."
			}
			appendDependencyCheck(report, check)
		}
		for _, feature := range dependencyFeaturesForSpec(spec) {
			if err := ctx.Err(); err != nil { return nil, err }
			available, detail := dependencyFeatureAvailable(feature)
			check := DependencyCheck{
				Core: state.Name, Kind: "provisioning_feature", Name: feature,
				Required: true, Available: available, Detail: detail,
			}
			if available {
				check.Severity = "ok"
			} else {
				check.Severity = "critical"
			}
			appendDependencyCheck(report, check)
		}
	}
	if report.Summary.Missing > 0 {
		report.Status = "critical"
	} else if report.Summary.Optional > 0 {
		report.Status = "attention"
	}
	return report, nil
}

func appendDependencyCheck(report *DependencyDiagnosticsReport, check DependencyCheck) {
	report.Summary.Checked++
	report.Checks = append(report.Checks, check)
	if check.Available {
		report.Summary.Available++
	} else if check.Required {
		report.Summary.Missing++
	} else {
		report.Summary.Optional++
	}
}

 
// dependencyFeaturesForSpec returns independently observable provisioning features.
// Features already covered by daemon or module checks are intentionally omitted.
func dependencyFeaturesForSpec(spec *coreSpec) []string {
	if spec == nil {
		return nil
	}
	var out []string
	for _, feature := range spec.feats {
		switch feature {
		case featPppd, featAccel, featStrongswan, featAmneziawg:
			out = append(out, feature)
		case featPptpCtrl, featKernelMods:
			// pptpctrl is checked as a required daemon; kernelmods is covered
			// by the core's required kernel-module checks.
		}
	}
	return dedupe(out)
}

// dependencyFeatureAvailable checks the installed runtime artifact, not merely
// whether this build embeds a bundle. All probes are read-only.
func dependencyFeatureAvailable(feature string) (bool, string) {
	switch feature {
	case featPppd:
		available := fileExists(backend.PppdSystem) || fileExists(backend.PppdBundled)
		return available, "Checks for a system or panel-bundled pppd executable."
	case featAccel:
		available := commandExists("accel-pppd") || backend.AccelBinPath("accel-pppd") != ""
		return available, "Checks for a system or extracted panel-bundled accel-pppd executable."
	case featStrongswan:
		available := ipsecAvailable()
		return available, "Checks for the configured IPsec implementation (bundled strongSwan or supported host IPsec daemon)."
	case featAmneziawg:
		available := moduleAvailable(amneziawgModule)
		return available, "Checks whether the AmneziaWG kernel module is loaded, built in, or resolvable by modprobe dry-run."
	default:
		return false, "Unknown provisioning feature; no availability probe is defined."
	}
}
