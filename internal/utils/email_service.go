package utils

import (
	"bytes"
	"fmt"
	"html/template"
	"log"
	"net/smtp"
	"os"
	"time"
	"ultahost-ai-gateway/internal/pkg/db"
)

// EmailService handles email operations
type EmailService struct {
	smtpHost     string
	smtpPort     string
	smtpUser     string
	smtpPassword string
	fromEmail    string
	fromName     string
}

// EmailConfig represents email configuration
type EmailConfig struct {
	SMTPHost     string
	SMTPPort     string
	SMTPUser     string
	SMTPPassword string
	FromEmail    string
	FromName     string
}

// NewEmailService creates a new email service
func NewEmailService(config EmailConfig) *EmailService {
	return &EmailService{
		smtpHost:     config.SMTPHost,
		smtpPort:     config.SMTPPort,
		smtpUser:     config.SMTPUser,
		smtpPassword: config.SMTPPassword,
		fromEmail:    config.FromEmail,
		fromName:     config.FromName,
	}
}

// NewEmailServiceFromEnv creates email service from environment variables
func NewEmailServiceFromEnv() *EmailService {
	return &EmailService{
		smtpHost:     getEnv("SMTP_HOST", "smtp.gmail.com"),
		smtpPort:     getEnv("SMTP_PORT", "587"),
		smtpUser:     getEnv("SMTP_USER", ""),
		smtpPassword: getEnv("SMTP_PASSWORD", ""),
		fromEmail:    getEnv("FROM_EMAIL", "noreply@ultahost.com"),
		fromName:     getEnv("FROM_NAME", "UltaHost"),
	}
}

// AgentRegistrationEmailData represents data for agent registration email
type AgentRegistrationEmailData struct {
	UserName         string
	AgentName        string
	AgentID          int
	VPSID            string
	VPSHostname      string
	RegistrationTime time.Time
	SupportEmail     string
}

// SendAgentRegistrationConfirmation sends confirmation email for agent registration
func (es *EmailService) SendAgentRegistrationConfirmation(userID int, agentID int, agentName, vpsID string) error {
	// Get user details
	userData, err := es.getUserDetails(userID)
	if err != nil {
		return fmt.Errorf("failed to get user details: %w", err)
	}

	// Get VPS details
	vpsData, err := es.getVPSDetails(vpsID)
	if err != nil {
		return fmt.Errorf("failed to get VPS details: %w", err)
	}

	// Prepare email data
	emailData := AgentRegistrationEmailData{
		UserName:         userData["name"].(string),
		AgentName:        agentName,
		AgentID:          agentID,
		VPSID:            vpsID,
		VPSHostname:      vpsData["hostname"].(string),
		RegistrationTime: time.Now(),
		SupportEmail:     "support@ultahost.com",
	}

	// Send email
	subject := fmt.Sprintf("Agent Registration Confirmation - %s", agentName)
	return es.sendTemplatedEmail(userData["email"].(string), subject, "agent_registration", emailData)
}

// getUserDetails retrieves user details from database
func (es *EmailService) getUserDetails(userID int) (map[string]interface{}, error) {
	query := `
		SELECT cu.email, c.name
		FROM customer_users cu
		JOIN customers c ON cu.customer_id = c.id
		WHERE cu.id = $1
	`

	var email, name string
	err := db.DB.QueryRow(query, userID).Scan(&email, &name)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"email": email,
		"name":  name,
	}, nil
}

// getVPSDetails retrieves VPS details from database
func (es *EmailService) getVPSDetails(vpsID string) (map[string]interface{}, error) {
	query := `
		SELECT hostname, ip_address, os
		FROM vps_instances
		WHERE id = $1
	`

	var hostname, ipAddress, os string
	err := db.DB.QueryRow(query, vpsID).Scan(&hostname, &ipAddress, &os)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"hostname":   hostname,
		"ip_address": ipAddress,
		"os":         os,
	}, nil
}

// sendTemplatedEmail sends an email using a template
func (es *EmailService) sendTemplatedEmail(to, subject, templateName string, data interface{}) error {
	// Get email template
	templateContent, err := es.getEmailTemplate(templateName)
	if err != nil {
		return fmt.Errorf("failed to get email template: %w", err)
	}

	// Parse template
	tmpl, err := template.New("email").Parse(templateContent)
	if err != nil {
		return fmt.Errorf("failed to parse email template: %w", err)
	}

	// Execute template
	var body bytes.Buffer
	if err := tmpl.Execute(&body, data); err != nil {
		return fmt.Errorf("failed to execute email template: %w", err)
	}

	// Send email
	return es.sendEmail(to, subject, body.String())
}

// getEmailTemplate returns the email template content
func (es *EmailService) getEmailTemplate(templateName string) (string, error) {
	templates := map[string]string{
		"agent_registration": `
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Agent Registration Confirmation</title>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .header { background-color: #f8f9fa; padding: 20px; text-align: center; border-radius: 5px; }
        .content { padding: 20px; }
        .footer { background-color: #f8f9fa; padding: 20px; text-align: center; border-radius: 5px; margin-top: 20px; }
        .info-box { background-color: #e9ecef; padding: 15px; border-radius: 5px; margin: 15px 0; }
        .success { color: #28a745; font-weight: bold; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>UltaHost Agent Registration</h1>
        </div>
        
        <div class="content">
            <p>Dear {{.UserName}},</p>
            
            <p class="success">Your agent has been successfully registered!</p>
            
            <div class="info-box">
                <h3>Registration Details:</h3>
                <ul>
                    <li><strong>Agent Name:</strong> {{.AgentName}}</li>
                    <li><strong>Agent ID:</strong> {{.AgentID}}</li>
                    <li><strong>VPS ID:</strong> {{.VPSID}}</li>
                    <li><strong>VPS Hostname:</strong> {{.VPSHostname}}</li>
                    <li><strong>Registration Time:</strong> {{.RegistrationTime.Format "2006-01-02 15:04:05 UTC"}}</li>
                </ul>
            </div>
            
            <p>Your agent is now ready to receive commands and perform tasks on your VPS. The agent has been configured with secure credentials and is ready for use.</p>
            
            <h3>Next Steps:</h3>
            <ul>
                <li>Your agent will automatically connect to our servers</li>
                <li>You can start sending commands through our API</li>
                <li>Monitor your agent's status through the dashboard</li>
            </ul>
            
            <p>If you have any questions or need assistance, please contact our support team at <a href="mailto:{{.SupportEmail}}">{{.SupportEmail}}</a>.</p>
        </div>
        
        <div class="footer">
            <p>Best regards,<br>The UltaHost Team</p>
            <p><small>This is an automated message. Please do not reply to this email.</small></p>
        </div>
    </div>
</body>
</html>
`,
	}

	template, exists := templates[templateName]
	if !exists {
		return "", fmt.Errorf("template %s not found", templateName)
	}

	return template, nil
}

// sendEmail sends a plain email
func (es *EmailService) sendEmail(to, subject, body string) error {
	// Check if email service is configured
	if es.smtpUser == "" || es.smtpPassword == "" {
		log.Printf("[EmailService] Email service not configured, skipping email to %s", to)
		return nil
	}

	// Set up authentication
	auth := smtp.PlainAuth("", es.smtpUser, es.smtpPassword, es.smtpHost)

	// Create message
	msg := fmt.Sprintf("From: %s <%s>\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n%s",
		es.fromName, es.fromEmail, to, subject, body)

	// Send email
	addr := fmt.Sprintf("%s:%s", es.smtpHost, es.smtpPort)
	err := smtp.SendMail(addr, auth, es.fromEmail, []string{to}, []byte(msg))
	if err != nil {
		return fmt.Errorf("failed to send email: %w", err)
	}

	log.Printf("[EmailService] Email sent successfully to %s", to)
	return nil
}

// SendSecurityAlert sends a security alert email
func (es *EmailService) SendSecurityAlert(userID int, alertType, description string) error {
	userData, err := es.getUserDetails(userID)
	if err != nil {
		return fmt.Errorf("failed to get user details: %w", err)
	}

	subject := fmt.Sprintf("Security Alert: %s", alertType)
	body := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Security Alert</title>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .header { background-color: #dc3545; color: white; padding: 20px; text-align: center; border-radius: 5px; }
        .content { padding: 20px; }
        .alert { background-color: #f8d7da; border: 1px solid #f5c6cb; padding: 15px; border-radius: 5px; margin: 15px 0; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Security Alert</h1>
        </div>
        
        <div class="content">
            <p>Dear {{.UserName}},</p>
            
            <div class="alert">
                <h3>Security Alert: {{.AlertType}}</h3>
                <p>{{.Description}}</p>
                <p><strong>Time:</strong> {{.Timestamp}}</p>
            </div>
            
            <p>If you did not perform this action, please contact our support team immediately.</p>
        </div>
    </div>
</body>
</html>
`, userData["name"], alertType, description, time.Now().Format("2006-01-02 15:04:05 UTC"))

	return es.sendEmail(userData["email"].(string), subject, body)
}

// getEnv gets an environment variable with a default value
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// Global email service instance
var EmailServiceInstance = NewEmailServiceFromEnv()

// Convenience functions
func SendAgentRegistrationConfirmation(userID int, agentID int, agentName, vpsID string) error {
	return EmailServiceInstance.SendAgentRegistrationConfirmation(userID, agentID, agentName, vpsID)
}

func SendSecurityAlert(userID int, alertType, description string) error {
	return EmailServiceInstance.SendSecurityAlert(userID, alertType, description)
}
