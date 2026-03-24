const nodemailer = require('nodemailer');

/**
 * Helper Function to Send Mail.
 */
exports.sendMail = (settings) => {
  const transportConfig = {
    host: process.env.SMTP_HOST,
    port: 465,
    secure: true,
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASSWORD,
    },
  };

  let transporter = nodemailer.createTransport(transportConfig);

  return transporter
    .sendMail(settings.mailOptions)
    .then(() => {
      settings.req.flash(settings.successfulType, { msg: settings.successfulMsg });
    })
    .catch((err) => {
      if (err.message === 'self signed certificate in certificate chain') {
        console.log('WARNING: SMTP certificate validation failed. Mail was not sent because insecure TLS fallback is disabled. Configure a valid certificate chain before retrying.');
        settings.req.flash(settings.errorType, { msg: settings.errorMsg });
        return err;
      }
      console.log(settings.loggingError, err);
      settings.req.flash(settings.errorType, { msg: settings.errorMsg });
      return err;
    });
};
