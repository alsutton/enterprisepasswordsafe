<%@ page language="java" contentType="text/html; charset=UTF-8" pageEncoding="UTF-8"%>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Enterprise Password Safe – Login</title>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/bootstrap.min.css">
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/bootstrap-theme.min.css">
    <script src="${pageContext.request.contextPath}/js/jquery.min.js"></script>
    <script src="${pageContext.request.contextPath}/js/bootstrap.min.js"></script>
</head>
<body class="container mt-5">
    <h2 class="mb-4 text-center">Login</h2>
    <form method="post" action="j_security_check" class="mx-auto" style="max-width: 400px;">
        <div class="mb-3">
            <label for="j_username" class="form-label">Username</label>
            <input type="text" class="form-control" id="j_username" name="j_username" required>
        </div>
        <div class="mb-3">
            <label for="j_password" class="form-label">Password</label>
            <input type="password" class="form-control" id="j_password" name="j_password" required>
        </div>
        <button type="submit" class="btn btn-primary w-100">Login</button>
    </form>
</body>
</html>
