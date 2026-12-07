/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Pruebas negativas de {@code POST /service/admin/users/{username}/reset-password}: cada una
 * verifica que el endpoint rechaza una petición que debe rechazar. A diferencia de {@link
 * AdminControllerTest}, corren sobre el contexto real de Spring y con la cadena de filtros de
 * seguridad, así que aplican tanto las reglas de {@code WebSecurityConfig} como {@code
 * @PreAuthorize}.
 */
class AdminControllerSecurityTest extends LessonTest {

  private static final String RESET_PASSWORD = "/service/admin/users/{username}/reset-password";

  @MockitoSpyBean private UserService userService;

  private MockMvc mvc;

  @BeforeEach
  void withSecurityFilterChain() {
    mvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  private static RequestPostProcessor loggedInAs(String username, String role) {
    var user = new WebGoatUser(username, "password", role);
    return authentication(
        UsernamePasswordAuthenticationToken.authenticated(user, "password", user.getAuthorities()));
  }

  /** Autorización: un usuario sin el rol de administrador no cambia la contraseña de otro. */
  @Test
  void usuarioSinRolAdminNoPuedeResetearLaContrasenaDelAdmin() throws Exception {
    mvc.perform(
            post(RESET_PASSWORD, "webgoat-admin")
                .with(loggedInAs("webgoat-user", WebGoatUser.ROLE_USER)))
        .andExpect(status().isForbidden());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Autenticación: sin sesión, la petición se rechaza con 401. */
  @Test
  void peticionSinSesionEsRechazada() throws Exception {
    mvc.perform(
            post(RESET_PASSWORD, "webgoat-admin")
                .with(anonymous())
                .header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Validación de entradas: un nombre con formato inválido se rechaza antes de llegar al servicio. */
  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "<img src=x onerror=alert(1)>",
        "admin",
        "usuario-con-un-nombre-demasiado-largo-para-ser-valido"
      })
  void nombreDeUsuarioInvalidoEsRechazado(String username) throws Exception {
    mvc.perform(
            post(RESET_PASSWORD, username)
                .with(loggedInAs("webgoat-admin", WebGoatUser.ROLE_ADMIN)))
        .andExpect(status().isBadRequest());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Manejo de errores: si falla la base de datos, la respuesta no expone la excepción. */
  @Test
  void errorInternoNoExponeDetalles() throws Exception {
    doThrow(new IllegalStateException("fallo en BD: jdbc:hsqldb:file:webgoat"))
        .when(userService)
        .resetPassword(eq("webgoat-user"), anyString());

    mvc.perform(
            post(RESET_PASSWORD, "webgoat-user")
                .with(loggedInAs("webgoat-admin", WebGoatUser.ROLE_ADMIN)))
        .andExpect(status().isInternalServerError())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("fallo en BD"))));
  }
}
