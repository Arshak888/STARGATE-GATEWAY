package controller

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

type DiagnosticsController struct {
	BaseController
	diagnosticsService service.DiagnosticsService
}

func NewDiagnosticsController(g *gin.RouterGroup) *DiagnosticsController {
	a := &DiagnosticsController{}
	g.POST("/run", a.run)
	g.POST("/audit", a.audit)
	g.POST("/deep-audit", a.deepAudit)
	g.POST("/service-health", a.serviceHealth)
	g.POST("/runtime", a.runtime)
	g.POST("/dependencies", a.dependencies)
	g.POST("/protocol-readiness", a.protocolReadiness)
	g.POST("/network-path", a.networkPath)
	g.GET("/live-network", a.liveNetwork)
	return a
}

type diagnosticsRunRequest struct {
	IncludeSpeedtest bool `json:"includeSpeedtest"`
}

func (a *DiagnosticsController) run(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	var req diagnosticsRunRequest
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			jsonMsg(c, "Invalid diagnostics request", err)
			return
		}
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()

	result, err := a.diagnosticsService.Run(ctx, req.IncludeSpeedtest)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrDiagnosticsBusy):
			c.JSON(http.StatusConflict, gin.H{"success": false, "msg": "A diagnostics run is already active"})
		case errors.Is(err, context.DeadlineExceeded):
			c.JSON(http.StatusGatewayTimeout, gin.H{"success": false, "msg": "Diagnostics timed out"})
		case errors.Is(err, context.Canceled):
			c.JSON(http.StatusRequestTimeout, gin.H{"success": false, "msg": "Diagnostics was canceled"})
		default:
			c.JSON(http.StatusBadGateway, gin.H{"success": false, "msg": "Diagnostics could not be completed"})
		}
		return
	}

	if c.Query("format") == "html" {
		c.Header("Cache-Control", "no-store")
		c.Data(http.StatusOK, "text/html; charset=utf-8", result.HTML)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, result.Report, nil)
}

func (a *DiagnosticsController) audit(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	report, err := (&service.VPSAuditService{}).Run(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.JSON(http.StatusRequestTimeout, gin.H{"success": false, "msg": "VPS audit was canceled"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "VPS audit could not be completed"})
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, report, nil)
}

func (a *DiagnosticsController) deepAudit(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	report, err := service.RunDeepVPSAudit(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.JSON(http.StatusRequestTimeout, gin.H{"success": false, "msg": "Deep VPS audit was canceled"})
		} else if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"success": false, "msg": "Deep VPS audit timed out"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Deep VPS audit could not be completed"})
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, report, nil)
}

func (a *DiagnosticsController) serviceHealth(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	report, err := (service.ServiceHealthService{}).Run(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.JSON(http.StatusRequestTimeout, gin.H{"success": false, "msg": "Service health inspection was canceled"})
		} else if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"success": false, "msg": "Service health inspection timed out"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Service health inspection could not be completed"})
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, report, nil)
}

func (a *DiagnosticsController) runtime(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	report, err := (service.RuntimeDiagnosticsService{}).Run(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.JSON(http.StatusRequestTimeout, gin.H{"success": false, "msg": "Runtime diagnostics were canceled"})
		} else if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"success": false, "msg": "Runtime diagnostics timed out"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Runtime diagnostics could not be completed"})
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, report, nil)
}

func (a *DiagnosticsController) dependencies(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	report, err := (service.DependencyDiagnosticsService{}).Run(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.JSON(http.StatusRequestTimeout, gin.H{"success": false, "msg": "Dependency diagnostics were canceled"})
		} else if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"success": false, "msg": "Dependency diagnostics timed out"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Dependency diagnostics could not be completed"})
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, report, nil)
}

func (a *DiagnosticsController) protocolReadiness(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	report, err := (service.ProtocolReadinessService{}).Run(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.JSON(http.StatusRequestTimeout, gin.H{"success": false, "msg": "Protocol readiness inspection was canceled"})
		} else if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"success": false, "msg": "Protocol readiness inspection timed out"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Protocol readiness inspection could not be completed"})
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, report, nil)
}

func (a *DiagnosticsController) networkPath(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	report, err := (service.NetworkPathDiagnosticsService{}).Run(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) { c.JSON(http.StatusRequestTimeout, gin.H{"success": false, "msg": "Network path inspection was canceled"})
		} else if errors.Is(err, context.DeadlineExceeded) { c.JSON(http.StatusGatewayTimeout, gin.H{"success": false, "msg": "Network path inspection timed out"})
		} else { c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Network path inspection could not be completed"}) }
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, report, nil)
}

func (a *DiagnosticsController) liveNetwork(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	jsonObj(c, gin.H{
		"history": service.GetLiveNetworkHistory(),
		"retention": service.LiveNetworkHistoryLimit(),
	}, nil)
}
