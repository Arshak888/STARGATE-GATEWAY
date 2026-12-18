package controller

import (
	"net/http"

	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

type InboundGeneratorController struct {
	BaseController
	generatorService service.InboundGeneratorService
}

func NewInboundGeneratorController(g *gin.RouterGroup) *InboundGeneratorController {
	a := &InboundGeneratorController{}
	g.POST("/preview", a.preview)
	return a
}

func (a *InboundGeneratorController) preview(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8192)
	var req service.InboundGeneratorRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, "Invalid inbound generator request", err)
		return
	}
	result, err := a.generatorService.Generate(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "msg": err.Error()})
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, result, nil)
}
